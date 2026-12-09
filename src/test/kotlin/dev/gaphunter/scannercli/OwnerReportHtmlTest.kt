package dev.gaphunter.scannercli

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Document
import org.w3c.dom.Element
import java.io.File
import java.nio.file.Files
import java.time.Instant
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

/** `--format html`: one self-contained page, the same content as the Markdown report, escaping and the CLI around it. */
class OwnerReportHtmlTest {

    private val now = Instant.parse("2026-12-08T14:03:59Z")

    private fun aws(file: String = "app/.env", line: Int = 1, testPath: Boolean = false) = ScanHit(
        file, line, 19, "AWS_ACCESS_KEY", "Looks like an AWS access key ID", Severity.HIGH,
        secretLength = 20, secretHead = "AKIAQ7LM", secretTail = "P8WZ", secretSha256 = "a$line", testPath = testPath,
    )

    private fun generic(file: String = "config.yml") = ScanHit(
        file, 4, 13, SecretDetector.GENERIC_KIND, "Assigned to 'API_KEY'", Severity.MEDIUM,
        secretLength = 20, secretHead = "q7Lm2xV9", secretTail = "3Nb6", secretSha256 = "g",
    )

    private fun stats() = ScanStats().apply { filesScanned = 12; durationMs = 340 }

    private fun html(hits: List<ScanHit>, threshold: Severity?, failOn: String, lang: Lang = Lang.EN, view: View = View(stats = stats())) =
        OwnerReport.renderHtml(hits, "my-repo", threshold, failOn, lang, view, now)

    private fun parse(page: String): Document {
        val f = DocumentBuilderFactory.newInstance()
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
        f.setFeature("http://xml.org/sax/features/external-general-entities", false)
        f.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        f.isExpandEntityReferences = false
        return f.newDocumentBuilder().parse(page.byteInputStream(Charsets.UTF_8))
    }

    private fun elements(doc: Document): List<Element> {
        val all = doc.getElementsByTagName("*")
        return (0 until all.length).map { all.item(it) as Element }
    }

    private fun rows(page: String) = Regex("""<tr><td class="file">""").findAll(page).count()

    // ---- the page ----

    @Test
    fun thePageIsSelfContainedAndLoadsNothing() {
        for (hits in listOf(emptyList(), listOf(aws(), generic()))) {
            val page = html(hits, Severity.MEDIUM, "all")
            assertTrue(page, page.startsWith("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\" />"))
            assertTrue(page.contains("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; " +
                "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\" />"))
            assertTrue(page.contains("<meta name=\"referrer\" content=\"no-referrer\" />"))
            assertTrue(page.endsWith("</html>"))
            for (banned in listOf("<script", " src=", "url(", "@import", "http://", "<img", "<link", "<iframe", "<form", "<base")) {
                assertFalse(banned, page.contains(banned, ignoreCase = true))
            }
            val hrefs = Regex("""href="([^"]*)"""").findAll(page).map { it.groupValues[1] }.toList()
            assertTrue(hrefs.toString(), hrefs.all { it.startsWith("https://") })
            assertEquals("every link opens without a referrer or opener", Regex("<a ").findAll(page).count(),
                Regex("""<a href="https://[^"]+" rel="noopener noreferrer">""").findAll(page).count())
        }
    }

    @Test
    fun thePageIsWellFormedAndAHostileNameComesBackAsText() {
        val nl = Char(10).toString()
        val rlo = Char(0x202E).toString()
        val evil = "a<script>alert(1)</script>&amp;\"'x\" onmouseover=\"y$nl<h1>Owned</h1>$rlo.env"
        val label = "dir<img src=x onerror=y>&\"'$nl"
        val hit = ScanHit(evil, 3, 1, "AWS_ACCESS_KEY", "d", Severity.HIGH, secretLength = 20,
            secretHead = "\"<b>&'", secretTail = "</a>")
        val page = OwnerReport.renderHtml(listOf(hit), label, Severity.HIGH, "high", Lang.EN, View(), now)
        val doc = parse(page)

        val allowed = setOf("html", "head", "meta", "title", "style", "body", "main", "p", "h1", "h2", "ul", "ol", "li",
            "strong", "code", "a", "table", "thead", "tbody", "tr", "th", "td", "span", "footer")
        val names = elements(doc).map { it.tagName }.toSet()
        assertTrue("unexpected elements: ${names - allowed}", allowed.containsAll(names))
        for (e in elements(doc)) {
            for (i in 0 until e.attributes.length) {
                val name = e.attributes.item(i).nodeName
                assertFalse("event handler $name on ${e.tagName}", name.lowercase().startsWith("on"))
            }
        }
        assertEquals("one h1", 1, doc.getElementsByTagName("h1").length)

        val fileCell = elements(doc).single { it.tagName == "td" && it.getAttribute("class") == "file" }
        assertEquals(consoleSafe(evil), fileCell.textContent)
        assertTrue(fileCell.textContent.contains("\\u000a") && fileCell.textContent.contains("\\u202e"))
        val title = doc.getElementsByTagName("title").item(0).textContent
        assertTrue(title, title.endsWith(": " + consoleSafe(label)))
        val value = elements(doc).filter { it.tagName == "code" }.map { it.textContent }
        assertTrue(value.toString(), value.contains("\"<b>...</a>"))
        assertFalse(page.contains(rlo))
    }

    // ---- the content ----

    @Test
    fun theStatusAndItsColourFollowTheFailOnLevel() {
        val both = listOf(aws(), generic())
        val cases = listOf(
            Triple(Severity.MEDIUM, "all", "<h1 class=\"status s-action\">2 possible secrets need action</h1>"),
            Triple(Severity.HIGH, "high", "<h1 class=\"status s-action\">2 possible secrets need action</h1>"),
            Triple(null, "none", "<h1 class=\"status s-review\">2 possible secrets to review</h1>"),
        )
        for ((threshold, failOn, expected) in cases) assertTrue(failOn, html(both, threshold, failOn).contains(expected))
        assertTrue(html(listOf(generic()), Severity.HIGH, "high").contains("<h1 class=\"status s-review\">1 possible secret to review</h1>"))
        assertTrue(html(listOf(generic()), Severity.HIGH, "high")
            .contains("<p>It is below the failure threshold <code>high</code>; review it anyway.</p>"))
        assertTrue(html(both, Severity.HIGH, "high").contains("<p>1 meets the failure threshold <code>high</code>.</p>"))
        assertTrue(html(both, Severity.HIGH, "high").contains("<p>The scan of <code>my-repo</code> found 2 possible secrets in 2 files.</p>"))
        assertTrue(html(listOf(aws()), Severity.HIGH, "high").contains("<p>It meets the failure threshold <code>high</code>.</p>"))
        assertTrue(html(both, null, "none").contains("<p>This check only reports: it does not fail on findings.</p>"))

        val clear = html(emptyList(), Severity.HIGH, "high")
        assertTrue(clear.contains("<h1 class=\"status s-clear\">No secrets found</h1>"))
        assertTrue(clear.contains("<p>The scan of <code>my-repo</code> found no credentials in 12 files.</p>"))
        for (absent in listOf("<table", "<h2>", "Git history", "<ul", "not-secret", "--explain", "(s)")) assertFalse(absent, clear.contains(absent))
    }

    @Test
    fun theNotASecretLineTheExplainHintAndTheHistoryWarningMatchTheMarkdown() {
        val page = html(listOf(aws(), generic()), Severity.HIGH, "high")
        assertTrue(page, page.contains("<p class=\"not-secret\"><strong>Not a secret?</strong> If it is a test value or an example, " +
            "replace it with an obvious placeholder (<code>REPLACE_ME</code>, <code>\${API_KEY}</code>) or add its path to " +
            "<code>.scannerignore</code>.</p>"))
        assertTrue(page.contains("<p>Every step for a rule, on your machine: <code>java -jar secret-scanner-cli-$VERSION.jar " +
            "--explain AWS_ACCESS_KEY</code></p>"))
        assertFalse(page.contains("If a value is real"))
        assertEquals(page, 2, Regex("Git history").findAll(page).count())
        val jwt = ScanHit("a.env", 1, 1, "JWT", "d", Severity.HIGH, secretLength = 20, secretHead = "abcdefgh", secretTail = "wxyz")
        assertTrue(html(listOf(jwt), Severity.HIGH, "high").contains("<p>If a value is real"))
        assertFalse(page.contains("**"))
        parse(page)
    }

    @Test
    fun eachRuleIsListedOnceHighFirstWithItsLinkAndARuleOutsideTheCatalogIsEscaped() {
        val page = html(listOf(generic(), aws("a.env"), aws("b.env")), Severity.MEDIUM, "all")
        val items = Regex("""<li><strong>[^<]*</strong> \(<code>([A-Z_]+)</code>, ([^)]+)\)""").findAll(page)
            .map { it.groupValues[1] to it.groupValues[2] }.toList()
        assertEquals(listOf("AWS_ACCESS_KEY" to "2 places", SecretDetector.GENERIC_KIND to "1 place"), items)
        val awsUrl = RemediationCatalog.of("AWS_ACCESS_KEY", Lang.EN)!!.docsUrl!!
        assertTrue(page.contains("<a href=\"$awsUrl\" rel=\"noopener noreferrer\">$awsUrl</a></li>"))

        val custom = ScanHit("x.cfg", 1, 1, "CUSTOM_TOKEN", "Matches <b>custom</b> & \"rule\"", Severity.MEDIUM,
            secretLength = 20, secretHead = "abcdefgh", secretTail = "wxyz")
        val other = html(listOf(custom), Severity.MEDIUM, "all")
        assertTrue(other, other.contains("<li><strong>Matches &lt;b&gt;custom&lt;/b&gt; &amp; &quot;rule&quot;</strong> " +
            "(<code>CUSTOM_TOKEN</code>, 1 place).</li>"))
        assertFalse(other.contains("<a "))
    }

    @Test
    fun theTableListsEveryFindingByDefaultHighFirstWithMaskedValues() {
        val short = ScanHit("s.env", 2, 1, "AWS_ACCESS_KEY", "d", Severity.HIGH, secretLength = 5, secretHead = "abcde", secretTail = "")
        val empty = ScanHit("e.env", 2, 1, "AWS_ACCESS_KEY", "d", Severity.HIGH, secretLength = 0, secretHead = "", secretTail = "")
        val page = html(listOf(generic("z.yml"), aws("t/fixture.env", testPath = true), short, empty), Severity.MEDIUM, "all")
        val files = Regex("""<tr><td class="file">([^<]*)""").findAll(page).map { it.groupValues[1] }.toList()
        assertEquals(listOf("e.env", "s.env", "t/fixture.env ", "z.yml"), files)
        assertTrue(page.contains("t/fixture.env <span class=\"tag\">(test or example)</span>"))
        assertTrue(page.contains("<td><code>AKIA...P8WZ</code></td>"))
        assertTrue(page.contains("<td><code>q7Lm...3Nb6</code></td>"))
        assertTrue(page.contains("<td><code>...</code></td>"))
        assertEquals(1, Regex("<td>\\(too short to show\\)</td>").findAll(page).count())
        assertFalse(page.contains("abcde"))
        assertTrue(page.contains("<td class=\"sev-high\">High</td>") && page.contains("<td class=\"sev-medium\">Medium</td>"))
        assertTrue(page.contains("<th scope=\"col\" class=\"num\">Line</th>"))

        val many = (1..150).map { aws("f$it.env", it) }
        val all = html(many, Severity.MEDIUM, "all")
        assertEquals(150, rows(all))
        assertFalse(all.contains("class=\"more\""))
        val ten = html(many, Severity.MEDIUM, "all", view = View(maxFindings = 10, stats = stats()))
        assertEquals(10, rows(ten))
        assertTrue(ten.contains("<p class=\"more\">Showing 10 of 150. The SARIF or JSON report lists all of them.</p>"))
        assertTrue(ten.contains("<h1 class=\"status s-action\">150 possible secrets need action</h1>"))
    }

    @Test
    fun theMarkdownAndHtmlReportsSayTheSameThing() {
        val red = String(Character.toChars(0x1F534))
        for ((hits, threshold, failOn) in listOf(Triple(listOf(aws(), generic()), Severity.HIGH, "high"),
            Triple(listOf(generic()), Severity.HIGH, "high"), Triple(emptyList<ScanHit>(), null, "none"))) {
            val md = OwnerReport.render(hits, "my-repo", threshold, failOn, Lang.EN, View(stats = stats()))
            val page = html(hits, threshold, failOn)
            val head = md.lines().first { it.startsWith("## ") || it.startsWith("> ### ") }
            val status = head.substringAfter("## ").substringAfter(" ")
            assertTrue(status, page.contains(">$status</h1>"))
            assertEquals(head.contains(red), page.contains("<h1 class=\"status s-action\">"))
        }
    }

    @Test
    fun spanishAndTheDateOfTheReport() {
        val es = html(listOf(aws(), generic()), Severity.HIGH, "high", Lang.ES)
        assertTrue(es.startsWith("<!DOCTYPE html>\n<html lang=\"es\">"))
        for (text in listOf("<h1 class=\"status s-action\">2 posibles secretos requieren acción</h1>",
            "1 alcanza el umbral de fallo <code>high</code>.", "<h2>Qué hacer primero</h2>",
            "<strong>¿No es un secreto?</strong>", "en 2 archivos.</p>",
            "<th scope=\"col\">Archivo</th>", "<td class=\"sev-high\">Alta</td>", "queda en el historial de Git",
            "<p>Generado el 2026-12-08 14:03 UTC.</p>")) {
            assertTrue(text, es.contains(text))
        }
        assertTrue(html(emptyList(), null, "none").contains("<p>Generated on 2026-12-08 14:03 UTC.</p>"))
        val other = OwnerReport.renderHtml(emptyList(), "x", null, "none", Lang.EN, View(), Instant.parse("2027-01-31T23:59:00Z"))
        assertTrue(other.contains("Generated on 2027-01-31 23:59 UTC."))
    }

    // ---- the CLI ----

    @Test
    fun theCliWritesThePageAndKeepsItsExitCode() {
        val dir = Files.createTempDirectory("owner-html").toFile()
        try {
            for ((kind, pair) in Fake.BY_KIND) File(dir, "${kind.lowercase()}.yml").writeText(pair.first + "\n")
            val all = runCli(dir.path, "--format", "html", "--no-banner")
            assertEquals(all.stderr, 1, all.exitCode)
            for ((kind, pair) in Fake.BY_KIND) {
                assertFalse("$kind leaks", all.stdout.contains(pair.second))
                assertTrue("$kind missing", all.stdout.contains("<code>$kind</code>"))
            }
            assertTrue(all.stdout.startsWith("<!DOCTYPE html>"))
            parse(all.stdout.trimEnd())
            assertEquals(0, runCli(dir.path, "--format", "html", "--no-fail").exitCode)

            val out = File(dir.parentFile, dir.name + "-report.html")
            try {
                val es = runCli(dir.path, "--format", "html", "--lang", "es", "--fail-on", "high", "--out", out.path, "--quiet")
                assertEquals(es.stderr, 1, es.exitCode)
                assertEquals("", es.stdout)
                assertTrue(out.readText().contains("<html lang=\"es\">"))
                assertTrue(out.readText().contains("requieren acción"))
            } finally {
                out.delete()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun theCliRefusesRevealAndAnUnknownSpelling() {
        val dir = Files.createTempDirectory("owner-html").toFile()
        try {
            File(dir, "a.env").writeText("AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
            val reveal = runCli(dir.path, "--format", "html", "--reveal", "8")
            assertEquals(2, reveal.exitCode)
            assertTrue(reveal.stderr, reveal.stderr.contains("--reveal does not apply to --format html"))
            assertEquals("", reveal.stdout)
            for (spelling in listOf("HTML", "htm", "html ")) assertEquals(spelling, 2, runCli(dir.path, "--format", spelling).exitCode)
            val ten = runCli(dir.path, "--format", "html", "--max-findings", "1", "--no-fail")
            assertEquals(ten.stderr, 0, ten.exitCode)
            assertEquals(1, rows(ten.stdout))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun htmlTextEscapesTheFiveCharactersAndNothingElse() {
        assertEquals("&amp;&lt;&gt;&quot;&#39;", htmlText("&<>\"'"))
        assertEquals("", htmlText(""))
        assertEquals("a b/c\\d", htmlText("a b/c\\d"))
        assertEquals("&amp;amp;", htmlText("&amp;"))
    }
}
