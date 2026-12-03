package dev.gaphunter.scannercli

/**
 * The text a person (or a coding agent) reads when the pre-commit hook runs: which
 * staged values look like secrets, and what to do before committing. Before the
 * commit the value is not in Git history yet, so the steps differ from
 * `--explain`'s, which assume a leak: fix the file, stage it again, and revoke
 * only if the value was exposed some other time. The secret itself is never
 * printed, only its masked view.
 */
internal fun renderStaged(hits: List<ScanHit>, threshold: Severity?, lang: Lang, view: View = View()): String {
    val t = if (lang == Lang.EN) StagedText.EN else StagedText.ES
    if (hits.isEmpty()) return t.none
    val sorted = hits.sortedWith(compareBy<ScanHit>({ it.file }, { it.line }, { it.column }, { it.kind }))
    val blocking = sorted.filter { threshold != null && it.severity >= threshold }
    val reported = sorted - blocking.toSet()
    val lines = mutableListOf<String>()

    fun list(items: List<ScanHit>) {
        val shown = view.maxFindings?.let { items.take(it) } ?: items
        val width = shown.maxOf { "${it.file}:${it.line}:${it.column}".length }
        for (h in shown) {
            val where = "${h.file}:${h.line}:${h.column}".padEnd(width)
            val masked = Mask.masked(h, view.reveal)
            val tag = if (h.testPath) " [test-or-example]" else ""
            lines += consoleSafe("  $where  ${h.kind} (${h.severity.label})${if (masked.isEmpty()) "" else "  $masked"}$tag")
        }
        if (shown.size < items.size) lines += t.more(items.size - shown.size)
    }

    if (blocking.isNotEmpty()) {
        lines += t.stopped(blocking.size)
        lines += ""
        list(blocking)
        for ((rule, group) in blocking.groupBy { it.kind }) {
            val r = RemediationCatalog.of(rule, lang) ?: continue
            val files = group.map { it.file }.distinct()
            lines += ""
            lines += "$rule: ${r.title}."
            lines += "  ${t.risk}: ${r.risk}"
            lines += "  ${t.notYet}"
            lines += "    1. ${t.takeOut}"
            lines += "    2. " + consoleSafe(t.stageAgain(files.joinToString(" ") { gitArg(it) }))
            lines += "    3. ${t.ifExposed(rule, r.docsUrl)}"
        }
        lines += ""
        lines += t.notASecret
    }
    if (reported.isNotEmpty()) {
        if (blocking.isNotEmpty()) lines += ""
        lines += if (blocking.isEmpty()) t.goAhead(reported.size) else t.alsoFound(reported.size)
        lines += ""
        list(reported)
        lines += ""
        lines += t.checkThese
    }
    return lines.joinToString("\n")
}

/** A path as one word for `git add`: plain when it is safe as is, double-quoted otherwise. */
private fun gitArg(path: String): String =
    if (Regex("""[A-Za-z0-9._/+@-]+""").matches(path)) path else "\"" + path.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

private class StagedText(
    val none: String,
    val stopped: (Int) -> String,
    val goAhead: (Int) -> String,
    val alsoFound: (Int) -> String,
    val more: (Int) -> String,
    val risk: String,
    val notYet: String,
    val takeOut: String,
    val stageAgain: (String) -> String,
    val ifExposed: (String, String?) -> String,
    val notASecret: String,
    val checkThese: String,
) {
    companion object {
        val EN = StagedText(
            none = "secret-scanner-cli: no secrets in the staged files",
            stopped = { n -> "secret-scanner-cli: this commit was stopped. ${if (n == 1) "1 secret" else "$n secrets"} in the staged files:" },
            goAhead = { n -> "secret-scanner-cli: the commit can go ahead, but ${if (n == 1) "1 value looks" else "$n values look"} like a secret:" },
            alsoFound = { n -> "Also found, not blocking the commit (${if (n == 1) "1 value" else "$n values"}):" },
            more = { n -> "  and $n more" },
            risk = "Risk",
            notYet = "It is not in Git history yet: the commit was stopped before it was made. To fix it:",
            takeOut = "Take the value out of the file and load it from an environment variable or a secret manager. Keep files such as .env out of Git with .gitignore.",
            stageAgain = { files -> "Stage the fixed file again (git add -- $files) and commit." },
            ifExposed = { rule, url ->
                "If this value was ever committed, pushed or shared before, it is already exposed: revoke or rotate it" +
                    (if (url != null) " ($url)." else ".") + " secret-scanner-cli --explain $rule lists every step."
            },
            notASecret = "Not a secret? Make it look like a placeholder (REPLACE_ME, \${API_KEY}) or add its path to .scannerignore.",
            checkThese = "If one of these is a real secret, take it out before you push: fix the file, stage it and run git commit --amend. " +
                "secret-scanner-cli --explain <RULE> lists the steps.",
        )
        val ES = StagedText(
            none = "secret-scanner-cli: no hay secretos en los cambios preparados para el commit",
            stopped = { n -> "secret-scanner-cli: se detuvo este commit. ${if (n == 1) "1 secreto" else "$n secretos"} en los cambios preparados:" },
            goAhead = { n -> "secret-scanner-cli: el commit puede seguir, pero ${if (n == 1) "1 valor parece" else "$n valores parecen"} un secreto:" },
            alsoFound = { n -> "También encontré, sin bloquear el commit (${if (n == 1) "1 valor" else "$n valores"}):" },
            more = { n -> "  y $n más" },
            risk = "Riesgo",
            notYet = "Todavía no está en el historial de Git: el commit se detuvo antes de hacerse. Para corregirlo:",
            takeOut = "Saca el valor del archivo y cárgalo desde una variable de entorno o un gestor de secretos. Deja archivos como .env fuera de Git con .gitignore.",
            stageAgain = { files -> "Vuelve a preparar el archivo corregido (git add -- $files) y haz el commit." },
            ifExposed = { rule, url ->
                "Si este valor ya se commiteó, se subió o se compartió antes, ya está expuesto: revócalo o rótalo" +
                    (if (url != null) " ($url)." else ".") + " secret-scanner-cli --explain $rule --lang es lista todos los pasos."
            },
            notASecret = "¿No es un secreto? Haz que parezca un valor de ejemplo (REPLACE_ME, \${API_KEY}) o agrega su ruta a .scannerignore.",
            checkThese = "Si alguno es un secreto real, sácalo antes de subir los cambios: corrige el archivo, prepáralo y usa git commit --amend. " +
                "secret-scanner-cli --explain <REGLA> --lang es lista los pasos.",
        )
    }
}
