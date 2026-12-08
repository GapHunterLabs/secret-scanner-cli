package dev.gaphunter.scannercli

import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * The report in plain language for whoever decides what happens next (a founder, a manager, a client) rather than
 * for whoever fixes the code: a status, the counts by severity, what to rotate first, and the findings with masked
 * values only. Two renderings of the same [Content]:
 *
 * - `--format markdown`, for a GitHub job summary or pull request comment. Everything that comes from the
 *   repository goes through [consoleSafe] and then [markdownText], so a file name cannot add HTML, a link, a table
 *   column or a line break.
 * - `--format html`, one self-contained page to send or print. Everything that comes from the repository goes
 *   through [consoleSafe] and then [htmlText]. The page loads nothing (no script, image, font or stylesheet from
 *   anywhere), and a Content-Security-Policy that allows only its own inline style stays as a second barrier in case
 *   an escape is ever missed. It is also well-formed XML, which the tests parse.
 */
internal object OwnerReport {
    /** Rows listed in Markdown when `--max-findings` is not set: a GitHub job summary holds at most 1 MiB per step. */
    const val DEFAULT_MAX_ROWS = 100

    private enum class Status { CLEAR, REVIEW, ACTION }

    private class RuleGroup(val rule: String, val count: Int, val title: String, val firstStep: String?, val docsUrl: String?)

    /** What both renderings show, worked out once so they cannot disagree. */
    private class Content(hits: List<ScanHit>, threshold: Severity?, lang: Lang, maxRows: Int?) {
        val total = hits.size
        val sorted = hits.sortedWith(compareBy<ScanHit>({ -it.severity.ordinal }, { it.file }, { it.line }, { it.column }, { it.kind }))
        val blocking = if (threshold == null) 0 else hits.count { it.severity >= threshold }
        val files = hits.map { it.file }.distinct().size
        val status = when {
            hits.isEmpty() -> Status.CLEAR
            blocking > 0 -> Status.ACTION
            else -> Status.REVIEW
        }
        val bySeverity = Severity.entries.reversed().map { s -> s to hits.count { it.severity == s } }.filter { it.second > 0 }
        val groups = sorted.groupBy { it.kind }.map { (rule, group) ->
            val r = RemediationCatalog.of(rule, lang)
            RuleGroup(rule, group.size, r?.title ?: group.first().description, r?.steps?.firstOrNull(), r?.docsUrl)
        }
        val rows = if (maxRows == null) sorted else sorted.take(maxRows)
    }

    private fun text(lang: Lang) = if (lang == Lang.EN) OwnerText.EN else OwnerText.ES

    private fun statusLine(t: OwnerText, c: Content) = when (c.status) {
        Status.CLEAR -> t.clear
        Status.ACTION -> t.action(c.total)
        Status.REVIEW -> t.review(c.total)
    }

    private fun levelLine(t: OwnerText, c: Content, threshold: Severity?, level: String) = when {
        threshold == null -> t.reportOnly
        c.blocking > 0 -> t.blockingCount(c.blocking, level)
        else -> t.noneBlocking(level)
    }

    fun render(
        hits: List<ScanHit>, label: String, threshold: Severity?, failOn: String, lang: Lang, view: View = View(),
    ): String {
        val t = text(lang)
        val c = Content(hits, threshold, lang, view.maxFindings ?: DEFAULT_MAX_ROWS)
        val out = mutableListOf<String>()

        out += when (c.status) {
            Status.CLEAR -> "## 🟢 ${statusLine(t, c)}"
            Status.ACTION -> "## 🔴 ${statusLine(t, c)}"
            Status.REVIEW -> "## 🟡 ${statusLine(t, c)}"
        }
        out += ""
        val where = markdownText(consoleSafe(label))
        if (hits.isEmpty()) {
            out += t.nothingFound(where, view.stats?.filesScanned)
        } else {
            out += t.found(c.total, c.files, where)
            out += ""
            out += levelLine(t, c, threshold, "`$failOn`")
            out += ""
            for ((s, n) in c.bySeverity) out += "- **${t.severityName(s)}:** $n ${t.severityMeaning(s)}"

            out += ""
            out += "### ${t.rotateFirst}"
            out += ""
            for ((i, g) in c.groups.withIndex()) {
                val first = g.firstStep?.let { " ${markdownText(it)}" } ?: ""
                val link = g.docsUrl?.let { " <$it>" } ?: ""
                out += "${i + 1}. **${markdownText(g.title)}** (`${g.rule}`, ${t.places(g.count)}).$first$link"
            }

            out += ""
            out += "### ${t.findings}"
            out += ""
            out += "| ${t.file} | ${t.line} | ${t.rule} | ${t.severity} | ${t.value} |"
            out += "|---|---:|---|---|---|"
            for (h in c.rows) {
                val tag = if (h.testPath) " ${t.testTag}" else ""
                val masked = Mask.masked(h).ifEmpty { t.hidden }
                out += "| ${markdownText(consoleSafe(h.file))}$tag | ${h.line} | `${h.kind}` | ${t.severityName(h.severity)} | " +
                    "${markdownText(consoleSafe(masked))} |"
            }
            if (c.rows.size < c.sorted.size) {
                out += ""
                out += t.more(c.rows.size, c.sorted.size)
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

    /** Stand-in for the part of a sentence that is already HTML, so the rest of the sentence can be escaped. */
    private val SLOT = Char(1).toString()

    /** Escapes [sentence] and then puts the HTML [part] in its slot. */
    private fun fill(sentence: String, part: String): String = htmlText(sentence).replace(SLOT, part)

    private val GENERATED = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC)

    /** All findings unless `--max-findings` is set: a file has no size limit like a job summary. */
    fun renderHtml(
        hits: List<ScanHit>, label: String, threshold: Severity?, failOn: String, lang: Lang, view: View = View(),
        now: Instant = Instant.now(),
    ): String {
        val t = text(lang)
        val c = Content(hits, threshold, lang, view.maxFindings)
        val where = "<code>${htmlText(consoleSafe(label))}</code>"
        val level = "<code>${htmlText(failOn)}</code>"
        val out = mutableListOf<String>()
        val statusClass = when (c.status) {
            Status.CLEAR -> "s-clear"
            Status.ACTION -> "s-action"
            Status.REVIEW -> "s-review"
        }

        out += "<!DOCTYPE html>"
        out += "<html lang=\"${if (lang == Lang.EN) "en" else "es"}\">"
        out += "<head>"
        out += "<meta charset=\"utf-8\" />"
        out += "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />"
        out += "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; " +
            "base-uri 'none'; form-action 'none'\" />"
        out += "<meta name=\"referrer\" content=\"no-referrer\" />"
        out += "<title>${htmlText(statusLine(t, c))}: ${htmlText(consoleSafe(label))}</title>"
        out += "<style>$STYLE</style>"
        out += "</head>"
        out += "<body>"
        out += "<main>"
        out += "<p class=\"tool\">secret-scanner-cli ${htmlText(VERSION)}</p>"
        out += "<h1 class=\"status $statusClass\">${htmlText(statusLine(t, c))}</h1>"
        if (hits.isEmpty()) {
            out += "<p>${fill(t.nothingFound(SLOT, view.stats?.filesScanned), where)}</p>"
        } else {
            out += "<p>${fill(t.found(c.total, c.files, SLOT), where)}</p>"
            out += "<p>${fill(levelLine(t, c, threshold, SLOT), level)}</p>"
            out += "<ul class=\"counts\">"
            for ((s, n) in c.bySeverity) {
                out += "<li><strong>${htmlText(t.severityName(s))}:</strong> $n ${htmlText(t.severityMeaning(s))}</li>"
            }
            out += "</ul>"

            out += "<h2>${htmlText(t.rotateFirst)}</h2>"
            out += "<ol>"
            for (g in c.groups) {
                val first = g.firstStep?.let { " ${htmlText(it)}" } ?: ""
                val link = g.docsUrl?.takeIf { it.startsWith("https://") }
                    ?.let { " <a href=\"${htmlText(it)}\" rel=\"noopener noreferrer\">${htmlText(it)}</a>" } ?: ""
                out += "<li><strong>${htmlText(g.title)}</strong> (<code>${htmlText(g.rule)}</code>, " +
                    "${htmlText(t.places(g.count))}).$first$link</li>"
            }
            out += "</ol>"

            out += "<h2>${htmlText(t.findings)}</h2>"
            out += "<table>"
            out += "<thead><tr><th scope=\"col\">${htmlText(t.file)}</th><th scope=\"col\" class=\"num\">${htmlText(t.line)}</th>" +
                "<th scope=\"col\">${htmlText(t.rule)}</th><th scope=\"col\">${htmlText(t.severity)}</th>" +
                "<th scope=\"col\">${htmlText(t.value)}</th></tr></thead>"
            out += "<tbody>"
            for (h in c.rows) {
                val tag = if (h.testPath) " <span class=\"tag\">${htmlText(t.testTag)}</span>" else ""
                val masked = Mask.masked(h)
                val value = if (masked.isEmpty()) htmlText(t.hidden) else "<code>${htmlText(consoleSafe(masked))}</code>"
                val sev = if (h.severity == Severity.HIGH) "sev-high" else "sev-medium"
                out += "<tr><td class=\"file\">${htmlText(consoleSafe(h.file))}$tag</td><td class=\"num\">${h.line}</td>" +
                    "<td><code>${htmlText(h.kind)}</code></td><td class=\"$sev\">${htmlText(t.severityName(h.severity))}</td>" +
                    "<td>$value</td></tr>"
            }
            out += "</tbody>"
            out += "</table>"
            if (c.rows.size < c.sorted.size) out += "<p class=\"more\">${htmlText(t.more(c.rows.size, c.sorted.size))}</p>"
        }

        out += "<footer>"
        if (hits.isNotEmpty()) out += "<p>${htmlText(t.history)}</p>"
        out += "<p>${htmlText(t.footer(VERSION, view.stats))}</p>"
        out += "<p>${htmlText(t.generated(GENERATED.format(now)))}</p>"
        out += "</footer>"
        out += "</main>"
        out += "</body>"
        out += "</html>"
        return out.joinToString("\n")
    }

    /** No url(), no @import: the page loads nothing. No `<` or `&`, so the style element stays well-formed XML. */
    private const val STYLE = ":root{color-scheme:light}" +
        "body{margin:0;background:#f6f7f9;color:#1d2433;font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}" +
        "main{max-width:960px;margin:0 auto;padding:32px 24px;background:#fff}" +
        ".tool{margin:0;color:#5b6474;font-size:13px}" +
        "h1{font-size:24px;margin:8px 0 16px;padding:12px 16px;border-radius:8px;border-left:6px solid}" +
        "h1::before{content:'';display:inline-block;width:12px;height:12px;border-radius:50%;margin-right:10px;" +
        "background:currentColor;vertical-align:middle}" +
        ".s-clear{background:#ecfdf3;color:#05603a;border-color:#12b76a}" +
        ".s-review{background:#fffaeb;color:#7a4b00;border-color:#f79009}" +
        ".s-action{background:#fef3f2;color:#912018;border-color:#f04438}" +
        "h2{font-size:18px;margin:28px 0 8px}" +
        "code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px;background:#f2f4f7;" +
        "padding:1px 4px;border-radius:4px}" +
        "table{border-collapse:collapse;width:100%;font-size:14px}" +
        "th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e4e7ec;vertical-align:top}" +
        "th{background:#f9fafb}" +
        "td.file{word-break:break-all}" +
        ".num{text-align:right}" +
        ".tag{color:#5b6474;font-size:12px}" +
        ".sev-high{color:#912018;font-weight:600}" +
        "footer{margin-top:32px;padding-top:12px;border-top:1px solid #e4e7ec;color:#5b6474;font-size:13px}" +
        "a{color:#1849a9}" +
        "@media print{body{background:#fff}main{padding:0}tr{break-inside:avoid}a{color:inherit}}"
}

private class OwnerText(
    val clear: String,
    val action: (Int) -> String,
    val review: (Int) -> String,
    val nothingFound: (String, Int?) -> String,
    val found: (Int, Int, String) -> String,
    val reportOnly: String,
    /** The level comes already formatted for the rendering: `` `high` `` in Markdown, `<code>high</code>` in HTML. */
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
    val generated: (String) -> String,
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
            blockingCount = { n, level -> "$n of them ${if (n == 1) "is" else "are"} at the level that fails this check ($level)." },
            noneBlocking = { level -> "None of them is at the level that fails this check ($level); review them anyway." },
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
            generated = { date -> "Generated on $date." },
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
            blockingCount = { n, level -> "${if (n == 1) "1 está" else "$n están"} en el nivel que hace fallar esta revisión ($level)." },
            noneBlocking = { level -> "Ninguno está en el nivel que hace fallar esta revisión ($level); revísalos igual." },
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
            generated = { date -> "Generado el $date." },
        )
    }
}
