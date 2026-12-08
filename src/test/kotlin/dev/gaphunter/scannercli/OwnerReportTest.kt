package dev.gaphunter.scannercli

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/** `--format markdown`: the status at every level, what to rotate, the table, its cap, escaping and the CLI around it. */
class OwnerReportTest {

    private val green = String(Character.toChars(0x1F7E2))
    private val yellow = String(Character.toChars(0x1F7E1))
    private val red = String(Character.toChars(0x1F534))

    private fun aws(file: String = "app/.env", line: Int = 1, testPath: Boolean = false) = ScanHit(
        file, line, 19, "AWS_ACCESS_KEY", "Looks like an AWS access key ID", Severity.HIGH,
        secretLength = 20, secretHead = "AKIAQ7LM", secretTail = "P8WZ", secretSha256 = "a$line", testPath = testPath,
    )

    private fun generic(file: String = "config.yml") = ScanHit(
        file, 4, 13, SecretDetector.GENERIC_KIND, "Assigned to 'API_KEY'", Severity.MEDIUM,
        secretLength = 20, secretHead = "q7Lm2xV9", secretTail = "3Nb6", secretSha256 = "g",
    )

    private fun stats() = ScanStats().apply { filesScanned = 12; durationMs = 340 }

    private fun render(hits: List<ScanHit>, threshold: Severity?, failOn: String, lang: Lang = Lang.EN, view: View = View(stats = stats())) =
        OwnerReport.render(hits, "my-repo", threshold, failOn, lang, view)

    /** The rows of the findings table (header and separator left out). */
    private fun rows(md: String) = md.lines().dropWhile { !it.startsWith("| File") && !it.startsWith("| Archivo") }.drop(2).takeWhile { it.startsWith("|") }

    /** Pipes that Markdown reads as column separators: the ones not escaped with a backslash. */
    private fun columns(row: String): Int {
        var n = 0
        for (i in row.indices) if (row[i] == '|' && (i == 0 || row[i - 1] != '\\')) n++
        return n
    }

    // ---- status ----

    @Test
    fun noFindingsIsGreenWithNoTableAndNoRotationAdvice() {
        val md = render(emptyList(), Severity.HIGH, "high")
        assertTrue(md, md.startsWith("## $green No secrets found"))
        assertTrue(md.contains("found no credentials in 12 file(s)."))
        assertFalse(md.contains("### "))
        assertFalse(md.contains("Git history"))
        assertTrue(md.contains("secret-scanner-cli $VERSION, 12 file(s) in 0.34 s."))
    }

    @Test
    fun theStatusFollowsTheFailOnLevel() {
        val both = listOf(aws(), generic())
        val cases = listOf(
            Triple(Severity.MEDIUM, "all", "## $red 2 possible secrets need action"),
            Triple(Severity.MEDIUM, "medium", "## $red 2 possible secrets need action"),
            Triple(Severity.HIGH, "high", "## $red 2 possible secrets need action"),
            Triple(null, "none", "## $yellow 2 possible secrets to review"),
        )
        for ((threshold, level, head) in cases) assertTrue(level, render(both, threshold, level).startsWith(head))
        assertTrue(render(both, Severity.HIGH, "high").contains("1 of them is at the level that fails this check (`high`)."))
        assertTrue(render(both, Severity.MEDIUM, "all").contains("2 of them are at the level"))
        assertTrue(render(both, null, "none").contains("This check only reports"))
        val onlyMedium = render(listOf(generic()), Severity.HIGH, "high")
        assertTrue(onlyMedium, onlyMedium.startsWith("## $yellow 1 possible secret to review"))
        assertTrue(onlyMedium.contains("None of them is at the level that fails this check (`high`)"))
    }

    @Test
    fun countsBySeverityListOnlyTheSeveritiesFound() {
        val md = render(listOf(aws(line = 1), aws(line = 2), generic()), Severity.HIGH, "high")
        assertTrue(md.contains("found 3 possible secret(s) in 2 file(s)"))
        assertTrue(md.contains("- **High:** 2 (the exact format"))
        assertTrue(md.contains("- **Medium:** 1 (a random-looking value"))
        assertFalse(render(listOf(aws()), Severity.HIGH, "high").contains("**Medium:**"))
    }

    // ---- what to rotate first ----

    @Test
    fun eachRuleIsListedOnceHighFirstWithItsPlacesAndRevocationLink() {
        val md = render(listOf(generic(), aws(line = 1), aws(file = "b.env", line = 7)), Severity.HIGH, "high")
        val section = md.substringAfter("### What to do first").substringBefore("### Findings").trim().lines()
        assertEquals(2, section.size)
        assertTrue(section[0], section[0].startsWith("1. **An AWS access key ID") && section[0].contains("(`AWS_ACCESS_KEY`, 2 places)."))
        assertTrue(section[0], section[0].contains("Revoke or rotate it in AWS now."))
        assertTrue(section[0], section[0].endsWith("<https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html>"))
        assertTrue(section[1], section[1].startsWith("2. **") && section[1].contains("(`GENERIC_HIGH_ENTROPY`, 1 place)."))
    }

    @Test
    fun aRuleOutsideTheCatalogFallsBackToItsDescriptionWithoutALink() {
        val odd = ScanHit("x.txt", 1, 1, "NOT_A_RULE", "Some <b>thing</b>", Severity.HIGH, secretLength = 20, secretHead = "abcdefgh", secretTail = "wxyz")
        val line = render(listOf(odd), Severity.HIGH, "high").lines().single { it.startsWith("1. ") }
        assertEquals("1. **Some \\<b\\>thing\\</b\\>** (`NOT_A_RULE`, 1 place).", line)
    }

    // ---- the table ----

    @Test
    fun theTableShowsMaskedValuesHighFirstWithTheTestTag() {
        val md = render(listOf(generic(), aws(file = "tests/fixture.env", testPath = true)), Severity.HIGH, "high")
        val r = rows(md)
        assertEquals(2, r.size)
        assertEquals("| tests/fixture.env (test or example) | 1 | `AWS_ACCESS_KEY` | High | AKIA...P8WZ |", r[0])
        assertEquals("| config.yml | 4 | `GENERIC_HIGH_ENTROPY` | Medium | q7Lm...3Nb6 |", r[1])
        assertFalse(md.contains("AKIAQ7LM"))
        val short = ScanHit("s.env", 1, 1, "AWS_ACCESS_KEY", "d", Severity.HIGH, secretLength = 5, secretHead = "abcde", secretTail = "bcde")
        assertTrue(render(listOf(short), Severity.HIGH, "high").contains("| ... |"))
        val empty = ScanHit("e.env", 1, 1, "AWS_ACCESS_KEY", "d", Severity.HIGH)
        assertTrue(render(listOf(empty), Severity.HIGH, "high").contains("| (too short to show) |"))
    }

    @Test
    fun theTableStopsAtOneHundredOrAtMaxFindingsAndSaysSo() {
        val many = (1..101).map { aws(file = "f%03d.env".format(it), line = it) }
        val md = render(many, Severity.HIGH, "high")
        assertEquals(100, rows(md).size)
        assertTrue(md.contains("Showing 100 of 101. The SARIF or JSON report lists all of them."))
        assertTrue(md.contains("(`AWS_ACCESS_KEY`, 101 places)"))
        val exactly = render(many.take(100), Severity.HIGH, "high")
        assertEquals(100, rows(exactly).size)
        assertFalse(exactly.contains("Showing"))
        val two = render(many, Severity.HIGH, "high", view = View(maxFindings = 2))
        assertEquals(2, rows(two).size)
        assertTrue(two.contains("Showing 2 of 101."))
    }

    @Test
    fun aHostileFileNameOrValueCannotAddHtmlLinksColumnsOrLines() {
        val nl = Char(10).toString()
        val evil = "a|b<script>x</script>`c`[l](javascript:x)#h*_~$nl| x | y |.env"
        val hit = ScanHit(evil, 3, 1, "AWS_ACCESS_KEY", "d", Severity.HIGH, secretLength = 20, secretHead = "ab|<i>", secretTail = "|]`*")
        val md = OwnerReport.render(listOf(hit), "dir<img src=x>|$nl# Owned", Severity.HIGH, "high", Lang.EN, View())
        val r = rows(md)
        assertEquals(md, 1, r.size)
        assertEquals(r[0], 6, columns(r[0]))
        for (raw in listOf("<script>", "$nl# Owned", "$nl| x |")) assertFalse(raw, md.contains(raw))
        assertFalse("a link survived", Regex("""(?<!\\)]\(""").containsMatchIn(md))
        // Every `<` Markdown would read as HTML is escaped; the only bare ones open the report's own https autolinks.
        val bare = Regex("""(?<!\\)<(?!https://)""").findAll(md).map { md.substring(it.range.first, minOf(md.length, it.range.first + 12)) }.toList()
        assertEquals(md, emptyList<String>(), bare)
        assertTrue(r[0], r[0].contains("\\<script\\>") && r[0].contains("\\[l\\]"))
        assertTrue(r[0], r[0].contains("\\\\u000a"))
        assertTrue(md.lines().none { it.startsWith("# ") })
    }

    // ---- Spanish ----

    @Test
    fun spanishCoversTheStatusTheTableAndTheAdvice() {
        val md = render(listOf(aws(), generic()), Severity.HIGH, "high", Lang.ES)
        assertTrue(md, md.startsWith("## $red 2 posibles secretos requieren acción"))
        for (text in listOf("encontró 2 posible(s) secreto(s) en 2 archivo(s)", "- **Alta:** 1", "- **Media:** 1",
            "### Qué hacer primero", "| Archivo | Línea | Regla | Severidad | Valor (enmascarado) |", "| Alta |",
            "queda en el historial de Git", "nunca contiene un secreto completo")) {
            assertTrue(text, md.contains(text))
        }
        assertTrue(md.contains("1 está en el nivel que hace fallar esta revisión (`high`)."))
        assertTrue(render(emptyList(), null, "none", Lang.ES).startsWith("## $green No se encontraron secretos"))
    }

    // ---- the CLI ----

    @Test
    fun theCliWritesTheReportAndKeepsItsExitCode() {
        val dir = Files.createTempDirectory("owner-report").toFile()
        try {
            for ((kind, pair) in Fake.BY_KIND) File(dir, "${kind.lowercase()}.yml").writeText(pair.first + "\n")
            val all = runCli(dir.path, "--format", "markdown", "--no-banner")
            assertEquals(all.stderr, 1, all.exitCode)
            for ((kind, pair) in Fake.BY_KIND) {
                assertFalse("$kind leaks", all.stdout.contains(pair.second))
                assertTrue("$kind missing", all.stdout.contains("`$kind`"))
            }
            assertTrue(all.stdout.startsWith("## $red"))
            assertEquals(0, runCli(dir.path, "--format", "markdown", "--no-fail").exitCode)

            val out = File(dir.parentFile, dir.name + "-report.md")
            try {
                val es = runCli(dir.path, "--format", "markdown", "--lang", "es", "--fail-on", "high", "--out", out.path, "--quiet")
                assertEquals(es.stderr, 1, es.exitCode)
                assertEquals("", es.stdout)
                assertTrue(out.readText().startsWith("## $red"))
                assertTrue(out.readText().contains("requieren acción"))
            } finally {
                out.delete()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun theCliRefusesRevealAndKeepsLangToTheFormatsThatUseIt() {
        val dir = Files.createTempDirectory("owner-report").toFile()
        try {
            File(dir, "a.env").writeText("AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
            val reveal = runCli(dir.path, "--format", "markdown", "--reveal", "8")
            assertEquals(2, reveal.exitCode)
            assertTrue(reveal.stderr, reveal.stderr.contains("--reveal does not apply to --format markdown"))
            assertEquals("", reveal.stdout)
            for (format in listOf("text", "json", "sarif")) {
                val r = runCli(dir.path, "--format", format, "--lang", "es")
                assertEquals(format, 2, r.exitCode)
                assertTrue(r.stderr, r.stderr.contains("--format markdown"))
            }
            assertEquals(2, runCli(dir.path, "--format", "Markdown").exitCode)
            assertEquals(2, runCli(dir.path, "--format", "md").exitCode)
            val revealText = runCli(dir.path, "--reveal", "8", "--no-fail")
            assertEquals(revealText.stderr, 0, revealText.exitCode)
        } finally {
            dir.deleteRecursively()
        }
    }
}
