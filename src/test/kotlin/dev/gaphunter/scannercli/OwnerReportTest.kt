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
        assertTrue(md.contains("The scan of `my-repo` found no credentials in 12 files."))
        assertFalse(md.contains("### "))
        assertFalse(md.contains("[!"))
        assertFalse(md.contains("Git history"))
        assertFalse(md.contains("Not a secret?"))
        assertFalse(md.contains("--explain"))
        assertTrue(md.contains("secret-scanner-cli $VERSION, 12 files in 0.34 s."))
        val one = render(emptyList(), Severity.HIGH, "high", view = View(stats = ScanStats().apply { filesScanned = 1; durationMs = 5 }))
        assertTrue(one, one.contains("found no credentials in 1 file.") && one.contains(", 1 file in 0.01 s."))
        val none = render(emptyList(), Severity.HIGH, "high", view = View())
        assertTrue(none, none.contains("found no credentials.") && none.contains("secret-scanner-cli $VERSION."))
    }

    @Test
    fun theStatusFollowsTheFailOnLevel() {
        val both = listOf(aws(), generic())
        val caution = "> [!CAUTION]\n> ### $red "
        val warning = "> [!WARNING]\n> ### $yellow "
        val cases = listOf(
            Triple(Severity.MEDIUM, "all", "${caution}2 possible secrets need action"),
            Triple(Severity.MEDIUM, "medium", "${caution}2 possible secrets need action"),
            Triple(Severity.HIGH, "high", "${caution}2 possible secrets need action"),
            Triple(null, "none", "${warning}2 possible secrets to review"),
        )
        for ((threshold, level, head) in cases) assertTrue(level, render(both, threshold, level).startsWith(head))
        // The status, the counts and the threshold stay inside the alert, in one quoted paragraph.
        assertTrue(render(both, Severity.HIGH, "high").contains(
            "\n>\n> The scan of `my-repo` found 2 possible secrets in 2 files. 1 meets the failure threshold `high`.\n\n- **High:**"))
        assertTrue(render(both, Severity.MEDIUM, "all").contains("All of them meet the failure threshold `all`."))
        assertTrue(render(listOf(aws(), aws(line = 2), generic()), Severity.HIGH, "high").contains(". 2 meet the failure threshold `high`."))
        assertTrue(render(listOf(aws()), Severity.HIGH, "high").contains("found 1 possible secret in 1 file. It meets the failure threshold `high`."))
        assertTrue(render(both, null, "none").contains("2 files. This check only reports"))
        val onlyMedium = render(listOf(generic()), Severity.HIGH, "high")
        assertTrue(onlyMedium, onlyMedium.startsWith("${warning}1 possible secret to review"))
        assertTrue(onlyMedium.contains("It is below the failure threshold `high`; review it anyway."))
        assertTrue(render(listOf(generic(), generic("b.yml")), Severity.HIGH, "high")
            .contains("All of them are below the failure threshold `high`; review them anyway."))
        for (old in listOf("(s)", "of them is", "of them are", "the level that fails", "|---:|")) {
            for (md in listOf(render(both, Severity.HIGH, "high"), onlyMedium, render(listOf(aws()), Severity.MEDIUM, "all"))) {
                assertFalse(old, md.contains(old))
            }
        }
    }

    @Test
    fun aTableCellIsACodeSpanWithEachPipeEscaped() {
        // Each expected value was rendered by GitHub's Markdown API in a three-column table: one cell, the same text.
        assertEquals("`a\\|b`", markdownCodeCell("a|b"))
        assertEquals("`a\\\\|b`", markdownCodeCell("a\\|b"))
        assertEquals("`\\|`", markdownCodeCell("|"))
        assertEquals("`` `\\|` ``", markdownCodeCell("`|`"))
        assertEquals("`x\\`", markdownCodeCell("x\\"))
        assertEquals("`@someone notes\\|x`", markdownCodeCell("@someone notes|x"))
        assertEquals("`notes #1.txt`", markdownCodeCell("notes #1.txt"))
        assertEquals("", markdownCodeCell(""))
        assertEquals(markdownCode("a`b c"), markdownCodeCell("a`b c"))
    }

    @Test
    fun aFileNameOrMaskedValueIsNeverAMentionOrAnIssueLink() {
        // Backslash escapes do not stop GitHub: `\@name` still notifies, `\#1` still links. Only a code span does.
        val names = listOf(
            "@octocat notes.txt", "@octocat,notes.txt", "@octocat(x).env", "@my-org/my-team keys.env",
            "notes #1.txt", "owner/repo#2.env", "GH-3.env", "a @octocat.txt",
        )
        val md = render(names.mapIndexed { i, n -> aws(file = n, line = i + 1) }, Severity.HIGH, "high")
        val r = rows(md)
        assertEquals(md, names.size, r.size)
        var outside = md
        for ((i, n) in names.withIndex()) {
            val row = r.single { it.contains("` | ${i + 1} | `") }
            assertEquals(row, "| `$n` | ${i + 1} | `AWS_ACCESS_KEY` | High | `AKIA...P8WZ` |", row)
            outside = outside.replace("`$n`", "FILE")
        }
        outside = outside.replace("`AKIA...P8WZ`", "VALUE")
        assertFalse(outside, outside.contains("@"))
        assertFalse(outside, Regex("#[0-9]").containsMatchIn(outside))

        val value = ScanHit("x.env", 1, 1, "AWS_ACCESS_KEY", "d", Severity.HIGH, secretLength = 20, secretHead = "@oct", secretTail = "#1|z")
        val row = rows(render(listOf(value), Severity.HIGH, "high")).single()
        assertEquals("| `x.env` | 1 | `AWS_ACCESS_KEY` | High | `@oct...#1\\|z` |", row)
        assertEquals(row, 6, columns(row))
    }

    @Test
    fun theScannedPathIsCodeThatNothingInsideCanClose() {
        assertEquals("`.`", markdownCode("."))
        assertEquals("``a`b``", markdownCode("a`b"))
        assertEquals("```` a```b` ````", markdownCode("a```b`"))
        assertEquals("`` `x ``", markdownCode("`x"))
        assertEquals("`  a  `", markdownCode(" a "))
        assertEquals("` a`", markdownCode(" a"))
        assertEquals("` `", markdownCode(" "))
        assertEquals("`  `", markdownCode("  "))
        assertEquals("", markdownCode(""))
        val md = OwnerReport.render(listOf(aws()), "a`b @octocat [l](x)", Severity.HIGH, "high", Lang.EN, View())
        assertTrue(md, md.contains("The scan of ``a`b @octocat [l](x)`` found"))
        assertTrue(OwnerReport.render(emptyList(), "", Severity.HIGH, "high", Lang.EN, View()).contains("The scan of  found no credentials."))
    }

    @Test
    fun countsBySeverityListOnlyTheSeveritiesFound() {
        val md = render(listOf(aws(line = 1), aws(line = 2), generic()), Severity.HIGH, "high")
        assertTrue(md.contains("found 3 possible secrets in 2 files."))
        assertTrue(md.contains("- **High:** 2 (the exact format"))
        assertTrue(md.contains("- **Medium:** 1 (a random-looking value"))
        assertFalse(render(listOf(aws()), Severity.HIGH, "high").contains("**Medium:**"))
    }

    // ---- what to rotate first ----

    @Test
    fun eachRuleIsListedOnceHighFirstWithItsPlacesAndRevocationLink() {
        val md = render(listOf(generic(), aws(line = 1), aws(file = "b.env", line = 7)), Severity.HIGH, "high")
        val section = md.substringAfter("### What to do first").substringBefore("**Not a secret?**").trim().lines()
        assertEquals(2, section.size)
        assertTrue(section[0], section[0].startsWith("1. **An AWS access key ID") && section[0].contains("(`AWS_ACCESS_KEY`, 2 places)."))
        assertTrue(section[0], section[0].contains("Revoke or rotate it in AWS now."))
        assertTrue(section[0], section[0].endsWith(
            "How to do it: [AWS guide](<https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html>)."))
        assertTrue(section[1], section[1].startsWith("2. **") && section[1].contains("(`GENERIC_HIGH_ENTROPY`, 1 place)."))
        assertFalse(section[1], section[1].contains("]("))
        // No address is left as visible text, where a narrow email would break it in two.
        assertFalse(md, Regex("""(?<!\(<)https://""").containsMatchIn(md))
        assertTrue(md.contains("\n\n**Not a secret?** If it is a test value or an example, replace it with an obvious placeholder " +
            "(`REPLACE_ME`, `\${API_KEY}`) or add its path to `.scannerignore`.\n\n### Findings"))
    }

    @Test
    fun everyProviderLinkOfTheCatalogBecomesALinkWithTheProviderName() {
        for (rule in RemediationCatalog.RULE_IDS) {
            val url = RemediationCatalog.of(rule, Lang.EN)!!.docsUrl ?: continue
            val hit = ScanHit("a.env", 1, 1, rule, "d", Severity.HIGH, secretLength = 20, secretHead = "abcdefgh", secretTail = "wxyz")
            val provider = RemediationCatalog.provider(rule)
            val en = render(listOf(hit), Severity.HIGH, "high")
            val es = render(listOf(hit), Severity.HIGH, "high", Lang.ES)
            val enLabel = if (provider == null) "the provider's guide" else "$provider guide"
            val esLabel = if (provider == null) "guía del proveedor" else "guía de $provider"
            assertTrue("$rule\n$en", en.contains("How to do it: [$enLabel](<$url>)."))
            assertTrue("$rule\n$es", es.contains("Cómo hacerlo: [$esLabel](<$url>)."))
        }
    }

    @Test
    fun onlyAnHttpsAddressThatCannotEndTheLinkEarlyBecomesALink() {
        assertEquals("https://a.example/x_(y)", OwnerReport.safeUrl("https://a.example/x_(y)"))
        for (bad in listOf(null, "", "http://a.example/x", "javascript:alert(1)", "HTTPS://a.example", "https://a.example/x>y",
            "https://a.example/<x", "https://a.example/x y", "https://a.example/x\ty", "https://a.example/\"x", "https://a.example/'x",
            "https://a.example/`x", " https://a.example/x")) {
            assertEquals(bad.toString(), null, OwnerReport.safeUrl(bad))
        }
    }

    @Test
    fun theGitHistoryWarningAppearsOnceAndOnlyWhenAStepDoesNotSayIt() {
        fun hit(rule: String) = ScanHit("a.env", 1, 1, rule, "d", Severity.HIGH, secretLength = 20, secretHead = "abcdefgh", secretTail = "wxyz")
        val closing = "If a value is real, deleting it from the file does not undo the leak"
        val awsOnly = render(listOf(aws()), Severity.HIGH, "high")
        assertEquals(awsOnly, 1, Regex("Git history").findAll(awsOnly).count())
        assertFalse(awsOnly.contains(closing))
        val jwt = render(listOf(hit("JWT")), Severity.HIGH, "high")
        assertEquals(jwt, 1, Regex("Git history").findAll(jwt).count())
        assertTrue(jwt.contains(closing))
        assertTrue(render(listOf(aws(), hit("JWT")), Severity.HIGH, "high").contains(closing))
        val odd = ScanHit("x.txt", 1, 1, "NOT_A_RULE", "d", Severity.HIGH, secretLength = 20, secretHead = "abcdefgh", secretTail = "wxyz")
        assertTrue(render(listOf(odd), Severity.HIGH, "high").contains(closing))
        val es = render(listOf(aws(), generic()), Severity.HIGH, "high", Lang.ES)
        assertEquals(es, 2, Regex("historial de Git").findAll(es).count())
        assertFalse(es.contains("Si un valor es real"))
        assertTrue(render(listOf(hit("JWT")), Severity.HIGH, "high", Lang.ES).contains("Si un valor es real"))
    }

    @Test
    fun englishAndSpanishAgreeOnWhichFirstStepsMentionGitHistory() {
        val covered = RemediationCatalog.RULE_IDS.filter { RemediationCatalog.firstStepCoversHistory(it, Lang.EN) }
        assertEquals(covered, RemediationCatalog.RULE_IDS.filter { RemediationCatalog.firstStepCoversHistory(it, Lang.ES) })
        assertTrue(covered.toString(), "AWS_ACCESS_KEY" in covered && SecretDetector.GENERIC_KIND in covered)
        assertFalse("JWT" in covered)
        assertFalse(RemediationCatalog.firstStepCoversHistory("NOT_A_RULE", Lang.EN))
    }

    @Test
    fun theExplainHintNamesTheFirstRuleTheCatalogKnows() {
        val md = render(listOf(generic(), aws()), Severity.HIGH, "high")
        assertTrue(md.contains("\nEvery step for a rule, on your machine: `java -jar secret-scanner-cli-$VERSION.jar --explain AWS_ACCESS_KEY`\n"))
        assertEquals(1, Regex("--explain").findAll(md).count())
        val odd = ScanHit("x.txt", 1, 1, "NOT_A_RULE", "d", Severity.HIGH, secretLength = 20, secretHead = "abcdefgh", secretTail = "wxyz")
        assertFalse(render(listOf(odd), Severity.HIGH, "high").contains("--explain"))
        assertTrue(render(listOf(odd, generic()), Severity.HIGH, "high").contains("--explain ${SecretDetector.GENERIC_KIND}`"))
        assertTrue(render(listOf(aws()), Severity.HIGH, "high", Lang.ES)
            .contains("Todos los pasos de una regla, en tu equipo: `java -jar secret-scanner-cli-$VERSION.jar --explain AWS_ACCESS_KEY`"))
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
        // Every column left-aligned: a right-aligned line number touched the rule next to it in a notification email.
        assertTrue(md.contains("| File | Line | Rule | Severity | Value (masked) |\n|---|---|---|---|---|\n"))
        assertEquals("| `tests/fixture.env` (test or example) | 1 | `AWS_ACCESS_KEY` | High | `AKIA...P8WZ` |", r[0])
        assertEquals("| `config.yml` | 4 | `GENERIC_HIGH_ENTROPY` | Medium | `q7Lm...3Nb6` |", r[1])
        assertFalse(md.contains("AKIAQ7LM"))
        val short = ScanHit("s.env", 1, 1, "AWS_ACCESS_KEY", "d", Severity.HIGH, secretLength = 5, secretHead = "abcde", secretTail = "bcde")
        assertTrue(render(listOf(short), Severity.HIGH, "high").contains("| `...` |"))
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
        val full = OwnerReport.render(listOf(hit), "dir<img src=x>|$nl# Owned", Severity.HIGH, "high", Lang.EN, View())
        // The scanned path is a code span, where Markdown reads no HTML; checked whole, then left out of the checks below.
        val path = "`dir<img src=x>|\\u000a# Owned`"
        assertTrue(full, full.contains("The scan of $path found"))
        // The report's own link to the provider's page, also left out: the checks below look for any other.
        val ownLink = "[AWS guide](<${RemediationCatalog.of("AWS_ACCESS_KEY", Lang.EN)!!.docsUrl}>)"
        assertTrue(full, full.contains(ownLink))
        // The file name and the masked value are code spans: whole, closed only by their own fence, every pipe escaped.
        val fileCell = markdownCodeCell(consoleSafe(evil))
        val valueCell = markdownCodeCell(consoleSafe(Mask.masked(hit)))
        for (cell in listOf(fileCell, valueCell)) {
            val fence = cell.takeWhile { it == '`' }
            val inner = cell.removePrefix(fence).removeSuffix(fence)
            assertTrue(cell, cell.endsWith(fence) && Regex("`+").findAll(inner).all { it.value.length < fence.length })
            assertTrue(cell, Regex("""(?<!\\)\|""").findAll(cell).none())
            assertFalse(cell, cell.contains(nl))
        }
        assertTrue(fileCell, fileCell.contains("<script>") && fileCell.contains("\\u000a"))
        val r0 = rows(full.replace(path, "PATH")).single()
        assertEquals(r0, "| $fileCell | 3 | `AWS_ACCESS_KEY` | High | $valueCell |", r0)
        assertEquals(r0, 6, columns(r0))
        // Outside those code spans, nothing a name or value brought in is read as HTML, a link, a column or a line.
        val md = full.replace(path, "PATH").replace(ownLink, "LINK").replace(fileCell, "FILE").replace(valueCell, "VALUE")
        assertEquals(md, 1, rows(md).size)
        for (raw in listOf("<script>", "$nl# Owned", "$nl| x |")) assertFalse(raw, md.contains(raw))
        assertFalse("a link survived", Regex("""(?<!\\)]\(""").containsMatchIn(md))
        // Every other `<` Markdown would read as HTML is escaped.
        val bare = Regex("""(?<!\\)<""").findAll(md).map { md.substring(it.range.first, minOf(md.length, it.range.first + 12)) }.toList()
        assertEquals(md, emptyList<String>(), bare)
        assertTrue(md.lines().none { it.startsWith("# ") })
    }

    // ---- Spanish ----

    @Test
    fun spanishCoversTheStatusTheTableAndTheAdvice() {
        val md = render(listOf(aws(), generic()), Severity.HIGH, "high", Lang.ES)
        assertTrue(md, md.startsWith("> [!CAUTION]\n> ### $red 2 posibles secretos requieren acción"))
        for (text in listOf("encontró 2 posibles secretos en 2 archivos.", "- **Alta:** 1", "- **Media:** 1",
            "### Qué hacer primero", "| Archivo | Línea | Regla | Severidad | Valor (enmascarado) |", "| Alta |",
            "queda en el historial de Git", "nunca contiene un secreto completo", "Cómo hacerlo: [guía de AWS](<https://",
            "**¿No es un secreto?** Si es un valor de prueba o de ejemplo", "12 archivos en 0.34 s.")) {
            assertTrue(text, md.contains(text))
        }
        assertTrue(md.contains("1 alcanza el umbral de fallo `high`."))
        assertTrue(render(listOf(aws()), Severity.HIGH, "high", Lang.ES).contains("encontró 1 posible secreto en 1 archivo. Alcanza el umbral de fallo `high`."))
        assertTrue(render(listOf(aws(), aws(line = 2)), Severity.HIGH, "high", Lang.ES).contains("Todos alcanzan el umbral de fallo `high`."))
        assertTrue(render(listOf(aws(), aws(line = 2), generic()), Severity.HIGH, "high", Lang.ES).contains(". 2 alcanzan el umbral de fallo `high`."))
        assertTrue(render(listOf(generic()), Severity.HIGH, "high", Lang.ES).contains("Está por debajo del umbral de fallo `high`; revísalo igual."))
        assertTrue(render(listOf(generic(), generic("b.yml")), Severity.HIGH, "high", Lang.ES)
            .contains("Todos están por debajo del umbral de fallo `high`; revísalos igual."))
        assertTrue(render(listOf(generic()), Severity.HIGH, "high", Lang.ES).startsWith("> [!WARNING]\n> ### $yellow 1 posible secreto para revisar"))
        for (old in listOf("(s)", "está en el nivel", "Ninguno está")) assertFalse(old, md.contains(old))
        val clear = render(emptyList(), null, "none", Lang.ES)
        assertTrue(clear.startsWith("## $green No se encontraron secretos"))
        assertTrue(clear, clear.contains("no encontró credenciales en 12 archivos.") && clear.contains("12 archivos en 0.34 s."))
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
            assertTrue(all.stdout, all.stdout.startsWith("> [!CAUTION]\n> ### $red"))
            assertEquals(0, runCli(dir.path, "--format", "markdown", "--no-fail").exitCode)

            val out = File(dir.parentFile, dir.name + "-report.md")
            try {
                val es = runCli(dir.path, "--format", "markdown", "--lang", "es", "--fail-on", "high", "--out", out.path, "--quiet")
                assertEquals(es.stderr, 1, es.exitCode)
                assertEquals("", es.stdout)
                assertTrue(out.readText().startsWith("> [!CAUTION]\n> ### $red"))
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
