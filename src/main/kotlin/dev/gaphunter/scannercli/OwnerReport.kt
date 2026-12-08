package dev.gaphunter.scannercli

/**
 * `--format markdown`: a one-page report in plain language for whoever decides what happens next (a founder, a
 * manager, a client) rather than for whoever fixes the code. A status line, the counts by severity, what to rotate
 * first, and a table of findings with masked values only. GitHub renders it in a job summary or a comment.
 *
 * Everything that comes from the repository (file names, masked values) goes through [consoleSafe] and then
 * [markdownText], so a file name cannot add HTML, a link, a table column or a line break to the report.
 */
internal object OwnerReport {
    /** Rows listed when `--max-findings` is not set: a GitHub job summary holds at most 1 MiB per step. */
    const val DEFAULT_MAX_ROWS = 100

    fun render(
        hits: List<ScanHit>, label: String, threshold: Severity?, failOn: String, lang: Lang, view: View = View(),
    ): String {
        val t = if (lang == Lang.EN) OwnerText.EN else OwnerText.ES
        val sorted = hits.sortedWith(compareBy<ScanHit>({ -it.severity.ordinal }, { it.file }, { it.line }, { it.column }, { it.kind }))
        val blocking = if (threshold == null) 0 else hits.count { it.severity >= threshold }
        val files = hits.map { it.file }.distinct().size
        val out = mutableListOf<String>()

        out += when {
            hits.isEmpty() -> "## 🟢 ${t.clear}"
            blocking > 0 -> "## 🔴 ${t.action(hits.size)}"
            else -> "## 🟡 ${t.review(hits.size)}"
        }
        out += ""
        val where = markdownText(consoleSafe(label))
        if (hits.isEmpty()) {
            out += t.nothingFound(where, view.stats?.filesScanned)
        } else {
            out += t.found(hits.size, files, where)
            out += ""
            out += when {
                threshold == null -> t.reportOnly
                blocking > 0 -> t.blockingCount(blocking, failOn)
                else -> t.noneBlocking(failOn)
            }
            out += ""
            for (s in Severity.entries.reversed()) {
                val n = hits.count { it.severity == s }
                if (n > 0) out += "- **${t.severityName(s)}:** $n ${t.severityMeaning(s)}"
            }

            out += ""
            out += "### ${t.rotateFirst}"
            out += ""
            var n = 0
            for ((rule, group) in sorted.groupBy { it.kind }) {
                val r = RemediationCatalog.of(rule, lang)
                val title = r?.title ?: group.first().description
                val first = r?.steps?.firstOrNull()?.let { " ${markdownText(it)}" } ?: ""
                val link = r?.docsUrl?.let { " <$it>" } ?: ""
                out += "${++n}. **${markdownText(title)}** (`$rule`, ${t.places(group.size)}).$first$link"
            }

            val limit = view.maxFindings ?: DEFAULT_MAX_ROWS
            val rows = sorted.take(limit)
            out += ""
            out += "### ${t.findings}"
            out += ""
            out += "| ${t.file} | ${t.line} | ${t.rule} | ${t.severity} | ${t.value} |"
            out += "|---|---:|---|---|---|"
            for (h in rows) {
                val tag = if (h.testPath) " ${t.testTag}" else ""
                val masked = Mask.masked(h).ifEmpty { t.hidden }
                out += "| ${markdownText(consoleSafe(h.file))}$tag | ${h.line} | `${h.kind}` | ${t.severityName(h.severity)} | " +
                    "${markdownText(consoleSafe(masked))} |"
            }
            if (rows.size < sorted.size) {
                out += ""
                out += t.more(rows.size, sorted.size)
            }
        }

        out += ""
        out += "---"
        out += ""
        if (hits.isNotEmpty()) {
            out += t.history
            out += ""
        }
        out += t.footer(VERSION, view.stats)
        return out.joinToString("\n")
    }
}

private class OwnerText(
    val clear: String,
    val action: (Int) -> String,
    val review: (Int) -> String,
    val nothingFound: (String, Int?) -> String,
    val found: (Int, Int, String) -> String,
    val reportOnly: String,
    val blockingCount: (Int, String) -> String,
    val noneBlocking: (String) -> String,
    val severityName: (Severity) -> String,
    val severityMeaning: (Severity) -> String,
    val rotateFirst: String,
    val places: (Int) -> String,
    val findings: String,
    val file: String, val line: String, val rule: String, val severity: String, val value: String,
    val testTag: String,
    val hidden: String,
    val more: (Int, Int) -> String,
    val history: String,
    val footer: (String, ScanStats?) -> String,
) {
    companion object {
        private fun seconds(stats: ScanStats) = "%.2f".format(java.util.Locale.ROOT, stats.durationMs / 1000.0)

        val EN = OwnerText(
            clear = "No secrets found",
            action = { n -> if (n == 1) "1 possible secret needs action" else "$n possible secrets need action" },
            review = { n -> if (n == 1) "1 possible secret to review" else "$n possible secrets to review" },
            nothingFound = { where, files ->
                "The scan of $where found no credentials" + (if (files != null) " in $files file(s)." else ".")
            },
            found = { n, files, where -> "The scan of $where found $n possible secret(s) in $files file(s)." },
            reportOnly = "This check only reports: it does not fail on findings.",
            blockingCount = { n, level -> "$n of them ${if (n == 1) "is" else "are"} at the level that fails this check (`$level`)." },
            noneBlocking = { level -> "None of them is at the level that fails this check (`$level`); review them anyway." },
            severityName = { s -> if (s == Severity.HIGH) "High" else "Medium" },
            severityMeaning = { s ->
                if (s == Severity.HIGH) "(the exact format of a known credential)"
                else "(a random-looking value assigned to a name such as password or token, or a key that is often public)"
            },
            rotateFirst = "What to do first",
            places = { n -> if (n == 1) "1 place" else "$n places" },
            findings = "Findings",
            file = "File", line = "Line", rule = "Rule", severity = "Severity", value = "Value (masked)",
            testTag = "(test or example)",
            hidden = "(too short to show)",
            more = { shown, total -> "Showing $shown of $total. The SARIF or JSON report lists all of them." },
            history = "If a value is real, deleting it from the file does not undo the leak: it stays in the Git history " +
                "and in every copy already pushed. Revoke or rotate it first.",
            footer = { version, stats ->
                "Values are masked: this report never holds a whole secret. secret-scanner-cli $version" +
                    (if (stats != null) ", ${stats.filesScanned} file(s) in ${seconds(stats)} s." else ".")
            },
        )
        val ES = OwnerText(
            clear = "No se encontraron secretos",
            action = { n -> if (n == 1) "1 posible secreto requiere acción" else "$n posibles secretos requieren acción" },
            review = { n -> if (n == 1) "1 posible secreto para revisar" else "$n posibles secretos para revisar" },
            nothingFound = { where, files ->
                "El escaneo de $where no encontró credenciales" + (if (files != null) " en $files archivo(s)." else ".")
            },
            found = { n, files, where -> "El escaneo de $where encontró $n posible(s) secreto(s) en $files archivo(s)." },
            reportOnly = "Esta revisión solo informa: no falla por los hallazgos.",
            blockingCount = { n, level -> "${if (n == 1) "1 está" else "$n están"} en el nivel que hace fallar esta revisión (`$level`)." },
            noneBlocking = { level -> "Ninguno está en el nivel que hace fallar esta revisión (`$level`); revísalos igual." },
            severityName = { s -> if (s == Severity.HIGH) "Alta" else "Media" },
            severityMeaning = { s ->
                if (s == Severity.HIGH) "(el formato exacto de una credencial conocida)"
                else "(un valor de aspecto aleatorio asignado a un nombre como password o token, o una clave que suele ser pública)"
            },
            rotateFirst = "Qué hacer primero",
            places = { n -> if (n == 1) "1 lugar" else "$n lugares" },
            findings = "Hallazgos",
            file = "Archivo", line = "Línea", rule = "Regla", severity = "Severidad", value = "Valor (enmascarado)",
            testTag = "(prueba o ejemplo)",
            hidden = "(demasiado corto para mostrarlo)",
            more = { shown, total -> "Se muestran $shown de $total. El informe SARIF o JSON los lista todos." },
            history = "Si un valor es real, borrarlo del archivo no deshace la filtración: queda en el historial de Git " +
                "y en cada copia ya subida. Revócalo o rótalo primero.",
            footer = { version, stats ->
                "Los valores van enmascarados: este informe nunca contiene un secreto completo. secret-scanner-cli $version" +
                    (if (stats != null) ", ${stats.filesScanned} archivo(s) en ${seconds(stats)} s." else ".")
            },
        )
    }
}
