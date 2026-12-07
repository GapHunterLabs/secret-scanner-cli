package dev.gaphunter.scannercli

import java.io.File

/**
 * `--agent-hook claude-code`: a Claude Code `PreToolUse` hook on the file tools. Claude Code sends the tool call as
 * JSON on stdin before it runs; exit 2 blocks the call, and the agent reads stderr as the reason. So a secret an agent
 * is about to write into a file is stopped before it reaches the disk, whatever the agent was told: the check does
 * not depend on the model following an instruction.
 *
 * Only what the call adds is blocked: the file as it would be after the call is scanned, and a finding counts when
 * the same value (same rule, same SHA-256) is not already in the file. A value written in two edits is caught once
 * the second one completes it; an edit to a file that already holds a secret is not stopped for that old secret.
 *
 * Fails closed: input that cannot be read (not JSON, a missing field, over [MAX_INPUT_BYTES]) and content over the
 * size limit block the call too (exit 2), so padding a file past the limit is no way around the check.
 */
internal object AgentHook {
    const val CLAUDE_CODE = "claude-code"
    val TARGETS = listOf(CLAUDE_CODE)

    /** Hook input larger than this is not parsed; the call is blocked. */
    const val MAX_INPUT_BYTES = 128L * 1024 * 1024

    class BadInput(message: String) : IllegalArgumentException(message)

    /**
     * What one tool call would leave in [file]. [before] is the file's current text, null when there is none (a new
     * file) or it could not be read. When an edit cannot be applied to the current text ([fragment]), [after] is only
     * the text being added, and line numbers count from its first line.
     */
    data class Change(val file: File, val before: String?, val after: String, val fragment: Boolean = false)

    /** The parsed call: the session's working directory, and the change, or null for a tool this hook does not check. */
    data class Call(val cwd: File?, val tool: String, val change: Change?)

    /** The file tools whose input says what lands in a file. Any other tool passes unchecked. */
    private val FILE_TOOLS = setOf("Write", "Edit", "MultiEdit")

    /**
     * Parses Claude Code's `PreToolUse` input. [readFile] returns a file's current text, or null when it does not
     * exist or cannot be read.
     */
    fun parse(input: String, readFile: (File) -> String?): Call {
        val root = try {
            MiniJson(input.removePrefix("\uFEFF")).parse()
        } catch (e: IllegalArgumentException) {
            throw BadInput("the hook input is not valid JSON (${e.message})")
        }
        if (root !is Map<*, *>) throw BadInput("the hook input must be a JSON object")
        val event = root["hook_event_name"]
        if (event != "PreToolUse") {
            throw BadInput("this hook runs on PreToolUse; hook_event_name is ${describe(event)}")
        }
        val tool = root["tool_name"] as? String ?: throw BadInput("tool_name is missing or not a string")
        val cwd = (root["cwd"] as? String)?.takeIf { it.isNotBlank() }?.let { File(it) }
        if (tool !in FILE_TOOLS) return Call(cwd, tool, null)

        val inputObj = root["tool_input"] as? Map<*, *> ?: throw BadInput("$tool: tool_input is missing or not an object")
        fun string(map: Map<*, *>, key: String, where: String = "tool_input"): String =
            map[key] as? String ?: throw BadInput("$tool: $where.$key is missing or not a string")
        fun flag(map: Map<*, *>, key: String, where: String = "tool_input"): Boolean = when (val v = map[key]) {
            null -> false
            is Boolean -> v
            else -> throw BadInput("$tool: $where.$key must be true or false")
        }

        val path = string(inputObj, "file_path")
        if (path.isBlank()) throw BadInput("$tool: tool_input.file_path is empty")
        val file = File(path)
        val current = readFile(file)

        val change = when (tool) {
            "Write" -> Change(file, current, string(inputObj, "content"))
            "Edit" -> applyEdits(file, current, listOf(Edit(string(inputObj, "old_string"), string(inputObj, "new_string"), flag(inputObj, "replace_all"))))
            else -> {
                val edits = inputObj["edits"] as? List<*> ?: throw BadInput("$tool: tool_input.edits is missing or not an array")
                if (edits.isEmpty()) throw BadInput("$tool: tool_input.edits is empty")
                applyEdits(file, current, edits.mapIndexed { n, e ->
                    val m = e as? Map<*, *> ?: throw BadInput("$tool: tool_input.edits[$n] is not an object")
                    val where = "tool_input.edits[$n]"
                    Edit(string(m, "old_string", where), string(m, "new_string", where), flag(m, "replace_all", where))
                })
            }
        }
        return Call(cwd, tool, change)
    }

    private data class Edit(val old: String, val new: String, val all: Boolean)

    /**
     * Applies [edits] in order to the current text, as the Edit tool would. When one cannot be applied (no current
     * text, or its old text is not there), the result is only the new text of every edit: that is what the call adds,
     * and it is all this hook can still check.
     */
    private fun applyEdits(file: File, current: String?, edits: List<Edit>): Change {
        if (current == null) {
            // Creating a file with an empty old_string: the new text is the whole file.
            if (edits.size == 1 && edits[0].old.isEmpty()) return Change(file, null, edits[0].new)
            return Change(file, null, edits.joinToString("\n") { it.new }, fragment = true)
        }
        val crlf = "\r\n" in current
        var text: String = current
        for (e in edits) {
            text = applyOne(text, e) ?: (if (crlf) applyOne(text, e.toCrlf()) else null)
                ?: return Change(file, current, edits.joinToString("\n") { it.new }, fragment = true)
        }
        return Change(file, current, text)
    }

    private fun applyOne(text: String, e: Edit): String? {
        if (e.old.isEmpty() || e.old !in text) return null
        return if (e.all) text.replace(e.old, e.new) else text.replaceFirst(e.old, e.new)
    }

    private fun Edit.toCrlf(): Edit {
        fun crlf(s: String) = s.replace("\r\n", "\n").replace("\n", "\r\n")
        return Edit(crlf(old), crlf(new), all)
    }

    /**
     * The findings [change] adds: those in the text after the call whose value is not already in the text before
     * it. Read with exactly the rules a file on disk gets, but with no binary or encoding sniff: the text is already
     * decoded, and a NUL character in it must not make the hook skip the content.
     */
    fun newFindings(change: Change, display: String, options: ScanOptions): List<ScanHit> {
        val name = change.file.name
        val after = Scanner.scanText(change.after, name, display, options)
        if (after.isEmpty() || change.before == null) return after
        val known = Scanner.scanText(change.before, name, display, options).map { it.kind to it.secretSha256 }.toSet()
        return after.filter { (it.kind to it.secretSha256) !in known }
    }

    private fun describe(v: Any?): String = when (v) {
        null -> "missing"
        is String -> "'${consoleSafe(v)}'"
        else -> "not a string"
    }
}

/**
 * The message the agent reads when a write is blocked: where, which rule, the masked value, and what to do instead.
 * Written for an agent and the person behind it. The secret itself is never printed, only its masked view.
 */
internal fun renderAgentBlock(
    hits: List<ScanHit>, change: AgentHook.Change, display: String, lang: Lang, maxFindings: Int? = null,
    explain: String = DEFAULT_EXPLAIN_COMMAND,
): String {
    val t = if (lang == Lang.EN) AgentText.EN else AgentText.ES
    val sorted = hits.sortedWith(compareBy<ScanHit>({ it.line }, { it.column }, { it.kind }))
    val shown = maxFindings?.let { sorted.take(it) } ?: sorted
    // Counted by value: one key written on two lines is one secret, listed at both places.
    val values = sorted.map { it.kind to it.secretSha256 }.distinct().size
    val lines = mutableListOf(consoleSafe(t.stopped(values, display)))
    if (change.fragment) lines += t.fragment
    lines += ""
    val width = shown.maxOf { "${it.line}:${it.column}".length }
    for (h in shown) {
        val where = "${t.line} ${"${h.line}:${h.column}".padEnd(width)}"
        val masked = Mask.masked(h)
        val tag = if (h.testPath) " [test-or-example]" else ""
        lines += consoleSafe("  $where  ${h.kind} (${h.severity.label})${if (masked.isEmpty()) "" else "  $masked"}$tag")
    }
    if (shown.size < sorted.size) lines += t.more(sorted.size - shown.size)
    for ((rule, _) in sorted.groupBy { it.kind }) {
        val r = RemediationCatalog.of(rule, lang) ?: continue
        lines += ""
        lines += "$rule: ${r.title}."
        lines += "  ${t.risk}: ${r.risk}"
        lines += consoleSafe("  ${t.exposed(explain, rule, r.docsUrl)}")
    }
    lines += ""
    lines += t.instead
    lines += "  1. ${t.readFromEnv}"
    lines += "  2. ${t.userPutsIt}"
    lines += ""
    lines += t.notASecret
    return lines.joinToString("\n")
}

internal class AgentText(
    val stopped: (Int, String) -> String,
    val fragment: String,
    val line: String,
    val more: (Int) -> String,
    val risk: String,
    val exposed: (String, String, String?) -> String,
    val instead: String,
    val readFromEnv: String,
    val userPutsIt: String,
    val notASecret: String,
) {
    companion object {
        val EN = AgentText(
            stopped = { n, file ->
                "secret-scanner-cli: this change to $file was blocked before it reached the disk. " +
                    "It adds ${if (n == 1) "1 secret" else "$n secrets"}:"
            },
            fragment = "(The edit does not apply to the file as it is now, so I checked only the text it adds; lines count from its first line.)",
            line = "line",
            more = { n -> "  and $n more" },
            risk = "Risk",
            exposed = { cmd, rule, url ->
                "If this value is real, it has already passed through this conversation: tell the user, so they can decide whether to revoke or rotate it" +
                    (if (url != null) " ($url)." else ".") + " $cmd --explain $rule lists every step."
            },
            instead = "To go on:",
            readFromEnv = "Do not write the value into any file. Write the code so it reads the value at run time from an environment variable " +
                "(process.env.NAME, os.environ[\"NAME\"], System.getenv(\"NAME\"), \${NAME}) or from a secret manager.",
            userPutsIt = "The real value goes in a file Git ignores, such as .env listed in .gitignore, or in the secret manager, and the user puts it there: " +
                "this check blocks it in any file you write, .env included.",
            notASecret = "Not a secret? Use an obvious placeholder (REPLACE_ME, \${API_KEY}), or ask the user to add the path to .scannerignore.",
        )
        val ES = AgentText(
            stopped = { n, file ->
                "secret-scanner-cli: se bloqueó este cambio en $file antes de llegar al disco. " +
                    "Agrega ${if (n == 1) "1 secreto" else "$n secretos"}:"
            },
            fragment = "(La edición no se aplica al archivo tal como está, así que revisé solo el texto que agrega; las líneas cuentan desde su primera línea.)",
            line = "línea",
            more = { n -> "  y $n más" },
            risk = "Riesgo",
            exposed = { cmd, rule, url ->
                "Si este valor es real, ya pasó por esta conversación: avísale al usuario para que decida si lo revoca o lo rota" +
                    (if (url != null) " ($url)." else ".") + " $cmd --explain $rule --lang es lista todos los pasos."
            },
            instead = "Para seguir:",
            readFromEnv = "No escribas el valor en ningún archivo. Escribe el código para que lea el valor al ejecutarse desde una variable de entorno " +
                "(process.env.NOMBRE, os.environ[\"NOMBRE\"], System.getenv(\"NOMBRE\"), \${NOMBRE}) o desde un gestor de secretos.",
            userPutsIt = "El valor real va en un archivo que Git ignora, como un .env listado en .gitignore, o en el gestor de secretos, y lo pone el usuario: " +
                "esta revisión lo bloquea en cualquier archivo que escribas, .env incluido.",
            notASecret = "¿No es un secreto? Usa un valor de ejemplo evidente (REPLACE_ME, \${API_KEY}) o pídele al usuario que agregue la ruta a .scannerignore.",
        )
    }
}
