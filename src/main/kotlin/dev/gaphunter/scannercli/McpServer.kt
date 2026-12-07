package dev.gaphunter.scannercli

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.LinkOption

/**
 * `--mcp`: a Model Context Protocol server on stdin and stdout, so a coding agent can check its own changes before it
 * finishes. One JSON-RPC message per line in, one per line out; stdout carries nothing else, and logs go to stderr.
 *
 * It speaks both generations of the protocol on one process:
 * - **2026-07-28** (stateless): every request names its version and client capabilities in `_meta`, and
 *   `server/discover` reports what the server supports.
 * - **2025-11-25 and 2025-06-18** (handshake): the client opens with `initialize`, and later requests carry no `_meta`.
 *
 * Tools:
 * - `scan_changes`: the files that differ from HEAD (modified, added, untracked and not ignored) and the secrets they
 *   add. A secret already in the HEAD version of the same file is counted, not listed. Values are only ever masked.
 * - `explain_rule`: what a rule finds, the risk and how to revoke or rotate the credential.
 *
 * Nothing outside the repository is read: `path` only narrows the list of changed files Git reports, so an absolute
 * path or one that climbs out with `..` is refused rather than opened. Requests are handled one at a time.
 */
internal class McpServer(
    private val top: File,
    private val lang: Lang,
    /** Reads the configuration and `.scannerignore` again for each scan; throws [ToolFailure] when they are invalid. */
    private val prepare: () -> Scan,
    private val out: OutputStream,
    private val log: (String) -> Unit,
) {
    class ToolFailure(message: String) : Exception(message)

    /** What one scan uses: the options, the `--fail-on` level that makes a finding blocking, and how many are listed. */
    data class Scan(val options: ScanOptions, val failOn: String, val threshold: Severity?, val maxFindings: Int)

    companion object {
        const val MODERN = "2026-07-28"
        val LEGACY = listOf("2025-11-25", "2025-06-18")
        const val MAX_MESSAGE_BYTES = 4 * 1024 * 1024
        const val MAX_FILES = 10_000
        const val DEFAULT_MAX_FINDINGS = 50
        const val MAX_SKIPPED_LISTED = 50
        private const val MAX_SAFE_INTEGER = 9007199254740991.0
        private const val META_VERSION = "io.modelcontextprotocol/protocolVersion"
        private const val META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
        private const val META_SERVER = "io.modelcontextprotocol/serverInfo"

        /** A `path` argument as a `/`-separated path inside the repository, or null for the whole repository. */
        internal fun scopeOf(path: String): String? {
            val s = path.replace('\\', '/').trim()
            if (s.startsWith("/") || Regex("^[A-Za-z]:").containsMatchIn(s)) {
                throw ToolFailure("path must be relative to the repository root, such as src or src/app.py")
            }
            val parts = ArrayList<String>()
            for (segment in s.split('/')) {
                when (segment) {
                    "", "." -> {}
                    ".." -> if (parts.isEmpty()) throw ToolFailure("path must stay inside the repository") else parts.removeAt(parts.size - 1)
                    else -> parts += segment
                }
            }
            return parts.joinToString("/").ifEmpty { null }
        }

        /** Whether [file], with every link on its way resolved, is still under [topReal] (already a real path). */
        internal fun insideRepo(topReal: java.nio.file.Path, file: File): Boolean = try {
            file.toPath().toRealPath().startsWith(topReal)
        } catch (e: IOException) {
            false
        }
    }

    private var legacyVersion: String? = null
    private val text = if (lang == Lang.EN) McpText.EN else McpText.ES

    /** Reads messages until [input] ends, answering each request in order. */
    fun serve(input: InputStream) {
        val reader = BufferedInputStream(input, 64 * 1024)
        val line = ByteArrayOutputStream()
        var tooLong = false
        while (true) {
            val b = reader.read()
            if (b < 0 || b == '\n'.code) {
                if (tooLong) {
                    error(null, -32600, "Invalid Request: a message is over ${MAX_MESSAGE_BYTES / (1024 * 1024)} MB; it was not read")
                } else if (line.size() > 0) {
                    handleBytes(line.toByteArray())
                }
                line.reset()
                tooLong = false
                if (b < 0) return
                continue
            }
            if (tooLong) continue
            if (line.size() >= MAX_MESSAGE_BYTES) {
                tooLong = true
                line.reset()
                continue
            }
            line.write(b)
        }
    }

    private fun handleBytes(bytes: ByteArray) {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        val message = try {
            decoder.decode(ByteBuffer.wrap(bytes)).toString().trimEnd('\r')
        } catch (e: CharacterCodingException) {
            return error(null, -32700, "Parse error: the message is not valid UTF-8")
        }
        if (message.isBlank()) return
        val parsed = try {
            MiniJson(message).parse()
        } catch (e: IllegalArgumentException) {
            return error(null, -32700, "Parse error: ${clip(e.message ?: "invalid JSON", 200)}")
        }
        handle(parsed)
    }

    private fun handle(msg: Any?) {
        if (msg is List<*>) return error(null, -32600, "Invalid Request: batches are not supported")
        if (msg !is Map<*, *>) return error(null, -32600, "Invalid Request: a message must be a JSON object")
        val hasId = msg.containsKey("id")
        val id = if (hasId) requestId(msg["id"]) else null
        if (hasId && id == null) return error(null, -32600, "Invalid Request: id must be a string or an integer")
        val method = msg["method"]
        if (method == null) {
            // A response from the client: this server sends no requests, so there is nothing to match it to.
            if (msg.containsKey("result") || msg.containsKey("error")) return log("ignored a response from the client")
            return error(id, -32600, "Invalid Request: method is missing")
        }
        if (method !is String) return error(id, -32600, "Invalid Request: method must be a string")
        if (msg["jsonrpc"] != "2.0") {
            return if (hasId) error(id, -32600, "Invalid Request: jsonrpc must be \"2.0\"") else Unit
        }
        if (!hasId) return  // A notification (initialized, cancelled...): never answered.
        val params = msg["params"]
        if (params != null && params !is Map<*, *>) return error(id, -32602, "Invalid params: params must be an object")
        try {
            dispatch(id!!, method, params as Map<*, *>?)
        } catch (e: Exception) {
            log("internal error on ${clip(method)}: ${e.javaClass.simpleName}")
            error(id, -32603, "Internal error: ${e.javaClass.simpleName}")
        }
    }

    /** A JSON-RPC id this server accepts: a string, or an integer that a double holds exactly. */
    private fun requestId(raw: Any?): Any? = when (raw) {
        is String -> raw
        is Double -> if (raw.isFinite() && raw == Math.rint(raw) && Math.abs(raw) <= MAX_SAFE_INTEGER) raw.toLong() else null
        else -> null
    }

    private fun dispatch(id: Any, method: String, params: Map<*, *>?) {
        if (method == "initialize") return initialize(id, params)
        val meta = params?.get("_meta")
        if (meta != null && meta !is Map<*, *>) return error(id, -32602, "Invalid params: _meta must be an object")
        val modern = meta is Map<*, *> && meta.containsKey(META_VERSION)
        if (modern) {
            val version = (meta as Map<*, *>)[META_VERSION]
            if (version !is String) return error(id, -32602, "Invalid params: _meta $META_VERSION must be a string")
            if (version != MODERN) {
                return error(id, -32022, "Unsupported protocol version", mapOf("supported" to listOf(MODERN), "requested" to clip(version)))
            }
            if (meta[META_CAPABILITIES] !is Map<*, *>) {
                return error(id, -32602, "Invalid params: _meta $META_CAPABILITIES is required and must be an object")
            }
        } else if (legacyVersion == null && method != "ping") {
            // A ping may come before initialize; anything else needs one era or the other.
            return error(id, -32602, "Invalid params: _meta $META_VERSION is required (or send initialize first)")
        }
        when (method) {
            "server/discover" ->
                if (modern) reply(id, true, discoverResult()) else error(id, -32601, "Method not found: server/discover needs _meta $META_VERSION")
            "ping" -> reply(id, modern, emptyMap<String, Any?>())
            "tools/list" ->
                if (params?.get("cursor") != null) error(id, -32602, "Invalid params: unknown cursor (the tool list has one page)")
                else reply(id, modern, mapOf("tools" to tools()))
            "tools/call" -> callTool(id, modern, params)
            else -> error(id, -32601, "Method not found: ${clip(method)}")
        }
    }

    private fun initialize(id: Any, params: Map<*, *>?) {
        val requested = params?.get("protocolVersion")
        if (requested !is String) return error(id, -32602, "Invalid params: initialize needs protocolVersion (a string)")
        val version = if (requested in LEGACY) requested else LEGACY.first()
        legacyVersion = version
        respond(id, linkedMapOf(
            "protocolVersion" to version,
            "capabilities" to mapOf("tools" to emptyMap<String, Any?>()),
            "serverInfo" to serverInfo(),
            "instructions" to text.instructions,
        ))
    }

    private fun discoverResult(): Map<String, Any?> = linkedMapOf(
        "supportedVersions" to listOf(MODERN),
        "capabilities" to mapOf("tools" to emptyMap<String, Any?>()),
        "instructions" to text.instructions,
    )

    private fun serverInfo() = linkedMapOf("name" to "secret-scanner-cli", "version" to VERSION)

    private fun tools(): List<Map<String, Any?>> {
        val readOnly = linkedMapOf("readOnlyHint" to true, "destructiveHint" to false, "idempotentHint" to true, "openWorldHint" to false)
        val string = { d: String -> linkedMapOf("type" to "string", "description" to d) }
        val strings = linkedMapOf("type" to "array", "items" to mapOf("type" to "string"))
        return listOf(
            linkedMapOf(
                "name" to "scan_changes",
                "title" to "Scan uncommitted changes for secrets",
                "description" to "Scans the files that differ from the last commit in this Git repository (modified, added, and " +
                    "untracked files that are not ignored) and reports the secrets they add: file, line, rule, the masked value " +
                    "(never the full value) and how to fix it. Run it before you finish a task that changed files. A secret that " +
                    "is already in the last commit of the same file is counted, not listed.",
                "inputSchema" to linkedMapOf(
                    "type" to "object",
                    "properties" to mapOf("path" to string("Only files under this path, relative to the repository root (a folder or a file). Optional.")),
                    "additionalProperties" to false,
                ),
                "outputSchema" to linkedMapOf(
                    "type" to "object",
                    "properties" to linkedMapOf(
                        "summary" to mapOf("type" to "object"),
                        "findings" to linkedMapOf("type" to "array", "items" to linkedMapOf(
                            "type" to "object",
                            "properties" to linkedMapOf(
                                "file" to mapOf("type" to "string"), "line" to mapOf("type" to "integer"),
                                "column" to mapOf("type" to "integer"), "rule" to mapOf("type" to "string"),
                                "severity" to mapOf("type" to "string"), "masked" to mapOf("type" to "string"),
                                "blocking" to mapOf("type" to "boolean"), "tags" to strings,
                            ),
                            "required" to listOf("file", "line", "column", "rule", "severity", "masked", "blocking"),
                        )),
                        "rules" to mapOf("type" to "object"),
                        "howToFix" to strings,
                        "skipped" to linkedMapOf("type" to "array", "items" to mapOf("type" to "object")),
                    ),
                    "required" to listOf("summary", "findings", "rules", "howToFix", "skipped"),
                ),
                "annotations" to readOnly,
            ),
            linkedMapOf(
                "name" to "explain_rule",
                "title" to "Explain a secret-scanner rule",
                "description" to "What a rule that scan_changes reports finds, the risk, and the steps to revoke or rotate the credential.",
                "inputSchema" to linkedMapOf(
                    "type" to "object",
                    "properties" to mapOf("rule" to string("The rule id, such as AWS_ACCESS_KEY.")),
                    "required" to listOf("rule"),
                    "additionalProperties" to false,
                ),
                "annotations" to readOnly,
            ),
        )
    }

    private fun callTool(id: Any, modern: Boolean, params: Map<*, *>?) {
        val name = params?.get("name") as? String ?: return error(id, -32602, "Invalid params: tools/call needs name (a string)")
        val args = when (val a = params["arguments"]) {
            null -> emptyMap<Any?, Any?>()
            is Map<*, *> -> a
            else -> return error(id, -32602, "Invalid params: arguments must be an object")
        }
        val run: (Map<*, *>) -> Map<String, Any?> = when (name) {
            "scan_changes" -> ::scanChanges
            "explain_rule" -> ::explainRule
            else -> return error(id, -32602, "Unknown tool: ${clip(name)}")
        }
        val result: Map<String, Any?> = try {
            val structured = run(args)
            linkedMapOf(
                "content" to listOf(mapOf("type" to "text", "text" to JsonOut.write(structured))),
                "structuredContent" to structured,
                "isError" to false,
            )
        } catch (e: ToolFailure) {
            toolError(e.message ?: "the tool failed")
        } catch (e: GitIndex.Failure) {
            toolError("git: ${e.message}")
        }
        reply(id, modern, result)
    }

    private fun toolError(message: String) = linkedMapOf(
        "content" to listOf(mapOf("type" to "text", "text" to message)),
        "isError" to true,
    )

    private fun checkArguments(args: Map<*, *>, tool: String, allowed: Set<String>) {
        val unknown = args.keys.map { it.toString() }.filter { it !in allowed }
        if (unknown.isNotEmpty()) {
            throw ToolFailure("$tool takes ${if (allowed.isEmpty()) "no arguments" else "only " + allowed.joinToString()}; got ${unknown.joinToString { clip(it) }}")
        }
    }

    private fun scanChanges(args: Map<*, *>): Map<String, Any?> {
        checkArguments(args, "scan_changes", setOf("path"))
        val scope = when (val p = args["path"]) {
            null -> null
            is String -> scopeOf(p)
            else -> throw ToolFailure("path must be a string")
        }
        val scan = prepare()
        val options = scan.options
        val stats = ScanStats()
        val inScope = GitIndex.changedSinceHead(top).filter { scope == null || it.path == scope || it.path.startsWith("$scope/") }
        val limited = inScope.size > MAX_FILES
        val skipped = mutableListOf<Pair<String, String>>()
        val withHits = mutableListOf<Pair<GitIndex.Changed, List<ScanHit>>>()
        var scanned = 0
        val topReal = top.toPath().toRealPath()
        for (c in inScope.take(MAX_FILES)) {
            if (options.ignore.matches(c.path, isDirectory = false)) { stats.excluded++; continue }
            val file = File(top, c.path)
            if (!Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) { skipped += c.path to "not a regular file"; continue }
            // A folder on the way that is a link (a symlink, or a junction on Windows) would lead out of the repository.
            if (!insideRepo(topReal, file)) { skipped += c.path to "outside the repository"; continue }
            if (options.maxFileBytes > 0 && file.length() > options.maxFileBytes) { skipped += c.path to "too large"; continue }
            val bytes = try {
                file.readBytes()
            } catch (e: IOException) {
                skipped += c.path to "unreadable"; continue
            }
            scanned++
            val hits = Scanner.scanBlob(bytes, c.path.substringAfterLast('/'), c.path, options, stats)
            if (hits.isNotEmpty()) withHits += c to hits
        }
        stats.binary.forEach { skipped += it to "binary" }
        stats.unreadable.forEach { skipped += it to "unreadable" }
        stats.tooLarge.forEach { skipped += it to "too large" }

        // What the HEAD version of each file already held is not new: an edit next to an old key is not a finding.
        val withHead = withHits.filter { it.first.headBlob != null }
        val before = HashMap<String, Set<Pair<String, String>>>()
        GitIndex.readBlobs(top, withHead.map { it.first.headBlob!! }, options.maxFileBytes) { n, content, _ ->
            val c = withHead[n].first
            // A HEAD version too large to read counts as empty, so its findings are all reported.
            before[c.path] = if (content == null) emptySet()
            else Scanner.scanBlob(content, c.path.substringAfterLast('/'), c.path, options, ScanStats()).map { it.kind to it.secretSha256 }.toSet()
        }
        val fresh = mutableListOf<ScanHit>()
        var alreadyCommitted = 0
        for ((c, hits) in withHits) {
            val old = before[c.path].orEmpty()
            for (h in hits) if ((h.kind to h.secretSha256) in old) alreadyCommitted++ else fresh += h
        }
        fresh.sortWith(compareBy<ScanHit>({ it.file }, { it.line }, { it.column }, { it.kind }))
        val shown = fresh.take(scan.maxFindings)
        val blocking = { h: ScanHit -> scan.threshold != null && h.severity >= scan.threshold }
        val rules = linkedMapOf<String, Any?>()
        for (rule in shown.map { it.kind }.distinct()) {
            val r = RemediationCatalog.of(rule, lang) ?: continue
            rules[rule] = linkedMapOf("title" to r.title, "risk" to r.risk, "steps" to r.steps, "docsUrl" to r.docsUrl)
        }
        return linkedMapOf(
            "summary" to linkedMapOf(
                "scannedFiles" to scanned,
                "newFindings" to fresh.size,
                "blocking" to fresh.count(blocking),
                "failOn" to scan.failOn,
                "listed" to shown.size,
                "alreadyCommitted" to alreadyCommitted,
                "excludedFiles" to stats.excluded,
                "skippedFiles" to skipped.size,
                "fileLimitReached" to limited,
                "message" to text.summary(fresh.size, fresh.count(blocking), shown.size, limited),
            ),
            "findings" to shown.map { h ->
                linkedMapOf(
                    "file" to h.file, "line" to h.line, "column" to h.column, "rule" to h.kind,
                    "severity" to h.severity.label, "masked" to Mask.masked(h), "blocking" to blocking(h),
                    "tags" to if (h.testPath) listOf("test-or-example") else emptyList<String>(),
                )
            },
            "rules" to rules,
            "howToFix" to if (fresh.isEmpty()) emptyList() else text.howToFix,
            "skipped" to skipped.take(MAX_SKIPPED_LISTED).map { (file, reason) -> linkedMapOf("file" to file, "reason" to reason) },
        )
    }

    private fun explainRule(args: Map<*, *>): Map<String, Any?> {
        checkArguments(args, "explain_rule", setOf("rule"))
        val rule = (args["rule"] as? String)?.trim()?.uppercase() ?: throw ToolFailure("rule is required (a string such as AWS_ACCESS_KEY)")
        val r = RemediationCatalog.of(rule, lang)
            ?: throw ToolFailure("unknown rule ${clip(rule)}; use a rule id that scan_changes reports, such as AWS_ACCESS_KEY")
        return linkedMapOf("rule" to rule, "title" to r.title, "what" to r.what, "risk" to r.risk, "steps" to r.steps, "docsUrl" to r.docsUrl)
    }

    // ---- writing ----

    private fun reply(id: Any, modern: Boolean, result: Map<String, Any?>) {
        if (!modern) return respond(id, result)
        val full = linkedMapOf<String, Any?>("resultType" to "complete")
        full.putAll(result)
        full["_meta"] = mapOf(META_SERVER to serverInfo())
        respond(id, full)
    }

    private fun respond(id: Any, result: Map<String, Any?>) =
        send(linkedMapOf("jsonrpc" to "2.0", "id" to id, "result" to result))

    private fun error(id: Any?, code: Int, message: String, data: Any? = null) {
        val err = linkedMapOf<String, Any?>("code" to code, "message" to message)
        if (data != null) err["data"] = data
        send(linkedMapOf("jsonrpc" to "2.0", "id" to id, "error" to err))
    }

    private fun send(message: Map<String, Any?>) {
        // jsonEscape writes every line break as an escape, so a message is always one line.
        out.write((JsonOut.write(message) + "\n").toByteArray(Charsets.UTF_8))
        out.flush()
    }

    /** A client-supplied name, short enough to echo in an error. */
    private fun clip(s: String, max: Int = 80) = if (s.length <= max) s else s.take(max) + "..."
}

/** Compact JSON for the server's messages: one line, keys in insertion order. */
internal object JsonOut {
    fun write(value: Any?): String = StringBuilder().also { append(it, value) }.toString()

    private fun append(sb: StringBuilder, value: Any?) {
        when (value) {
            null -> sb.append("null")
            is String -> sb.append('"').append(jsonEscape(value)).append('"')
            is Boolean, is Int, is Long -> sb.append(value.toString())
            is Map<*, *> -> {
                sb.append('{')
                var first = true
                for ((k, v) in value) {
                    if (!first) sb.append(',')
                    first = false
                    append(sb, k.toString())
                    sb.append(':')
                    append(sb, v)
                }
                sb.append('}')
            }
            is List<*> -> {
                sb.append('[')
                value.forEachIndexed { i, v -> if (i > 0) sb.append(','); append(sb, v) }
                sb.append(']')
            }
            else -> throw IllegalArgumentException("no JSON form for ${value.javaClass.simpleName}")
        }
    }
}

private class McpText(
    val instructions: String,
    val summary: (found: Int, blocking: Int, listed: Int, limited: Boolean) -> String,
    val howToFix: List<String>,
) {
    companion object {
        private fun fixes(t: AgentText, exposed: String) = listOf(t.readFromEnv, t.userPutsIt, exposed, t.notASecret)

        val EN = McpText(
            instructions = "Call scan_changes before you finish a task that changed files in this repository, and fix every " +
                "blocking finding before you report the task as done. Findings show masked values only. Never write a secret " +
                "into a file: read it from an environment variable that the user sets.",
            summary = { found, blocking, listed, limited ->
                (if (found == 0) "No new secrets in the changed files."
                else "$found new secret(s) in the changed files, $blocking blocking at the configured level" +
                    (if (listed < found) "; the first $listed are listed." else ".")) +
                    (if (limited) " Only the first ${McpServer.MAX_FILES} changed files were scanned." else "")
            },
            howToFix = fixes(AgentText.EN, "If a value is real, it has already passed through this conversation: tell the user, so they can " +
                "decide whether to revoke or rotate it. explain_rule lists the steps."),
        )
        val ES = McpText(
            instructions = "Llama a scan_changes antes de terminar una tarea que cambió archivos de este repositorio, y corrige todo " +
                "hallazgo que bloquea antes de dar la tarea por hecha. Los hallazgos muestran solo valores enmascarados. Nunca " +
                "escribas un secreto en un archivo: léelo de una variable de entorno que define el usuario.",
            summary = { found, blocking, listed, limited ->
                (if (found == 0) "No hay secretos nuevos en los archivos cambiados."
                else "$found secreto(s) nuevo(s) en los archivos cambiados, $blocking bloquean con el nivel configurado" +
                    (if (listed < found) "; se listan los primeros $listed." else ".")) +
                    (if (limited) " Solo se revisaron los primeros ${McpServer.MAX_FILES} archivos cambiados." else "")
            },
            howToFix = fixes(AgentText.ES, "Si un valor es real, ya pasó por esta conversación: avísale al usuario para que decida si lo " +
                "revoca o lo rota. explain_rule lista los pasos."),
        )
    }
}
