package dev.gaphunter.scannercli

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Each SARIF rule carries the fix from the `--explain` catalog (`fullDescription`, `help` in text and Markdown,
 * `helpUri`), so GitHub code scanning shows it next to the alert.
 */
class SarifRuleHelpTest {

    @Suppress("UNCHECKED_CAST")
    private fun rules(sarif: String): Map<String, Map<String, Any?>> {
        val root = StrictJson(sarif).parse() as Map<String, Any?>
        val run = (root["runs"] as List<Any?>)[0] as Map<String, Any?>
        val driver = (run["tool"] as Map<String, Any?>)["driver"] as Map<String, Any?>
        return (driver["rules"] as List<Map<String, Any?>>).associateBy { it["id"] as String }
    }

    @Suppress("UNCHECKED_CAST")
    private fun Map<String, Any?>.text(key: String, field: String = "text") = (this[key] as Map<String, Any?>?)?.get(field) as String?

    /** Undoes [markdownText]: autolinks back to plain links, then each `\x` back to `x`. */
    private fun unescape(md: String) =
        Regex("""\\(.)""").replace(Regex("""<(https://[^>]+)>""").replace(md) { it.groupValues[1] }) { it.groupValues[1] }

    private val all by lazy { rules(renderSarif(SecretDetector.KINDS.map { ScanHit("a.kt", 1, 1, it, "d") })) }

    @Test
    fun everyRuleCarriesItsFix() {
        assertEquals(SecretDetector.KINDS.toSet(), all.keys)
        for (k in SecretDetector.KINDS) {
            val r = RemediationCatalog.of(k, Lang.EN)!!
            val rule = all.getValue(k)
            assertEquals(k, r.title + ".", rule.text("fullDescription"))
            val text = rule.text("help")!!
            assertTrue(k, text.contains("\nRisk: ${r.risk}\n") && text.contains("\nWhat to do:\n1. "))
            val md = rule.text("help", "markdown")!!
            assertTrue(k, md.contains("**Risk:** ") && md.contains("**What to do:**\n\n1. "))
            assertEquals(k, r.steps.size, md.lines().count { Regex("""^\d+\. """).containsMatchIn(it) })
            assertEquals(k, r.docsUrl, rule["helpUri"])
            r.docsUrl?.let { assertTrue(k, it.startsWith("https://")) }
        }
        assertTrue("some rules have a provider page", all.values.any { it["helpUri"] != null })
        assertTrue("and some do not", all.values.any { !it.containsKey("helpUri") })
    }

    @Test
    fun theHelpTextIsTheExplanationWithoutItsHeader() {
        for (k in SecretDetector.KINDS) {
            val explanation = renderExplanation(k, RemediationCatalog.of(k, Lang.EN)!!, Lang.EN)
            assertEquals(k, explanation.substringAfter("\n").replace("\n  ", "\n"), all.getValue(k).text("help")!!.substringAfter("\n"))
        }
    }

    @Test
    fun theMarkdownShowsTheSameWordsWithNothingLeftUnescaped() {
        for (k in RemediationCatalog.RULE_IDS) {
            val r = RemediationCatalog.of(k, Lang.EN)!!
            for (plain in listOf(r.title, r.risk) + r.steps) {
                val md = markdownText(plain)
                assertEquals(k, plain, unescape(md))
                val bare = Regex("""\\.""").replace(Regex("""<https://[^>]+>""").replace(md, ""), "")
                assertFalse("$k: $md", Regex("""[\\`*_\[\]<>|#~]""").containsMatchIn(bare))
            }
        }
    }

    @Test
    fun markdownTextEscapesEachSpecialCharacter() {
        assertEquals("", markdownText(""))
        assertEquals("plain words.", markdownText("plain words."))
        for (c in "\\`*_[]<>|#~") assertEquals("$c", "a\\${c}b", markdownText("a${c}b"))
        assertEquals("${'$'}{API\\_KEY} and .env", markdownText("\${API_KEY} and .env"))
    }

    @Test
    fun linksBecomeAutolinksWithPunctuationOutside() {
        assertEquals("See <https://example.com/a_b?x=1>.", markdownText("See https://example.com/a_b?x=1."))
        assertEquals("<https://a.example/x>", markdownText("https://a.example/x"))
        assertEquals("(<https://a.example/x>).", markdownText("(https://a.example/x)."))
        assertEquals("<https://a.example/1>, <https://b.example/2>; done", markdownText("https://a.example/1, https://b.example/2; done"))
        assertEquals("a\\_b <https://a.example/c_d> e\\_f", markdownText("a_b https://a.example/c_d e_f"))
        // Not a link: no host after the scheme, or plain http.
        assertEquals("https://", markdownText("https://"))
        assertEquals("http://a.example/x\\_y", markdownText("http://a.example/x_y"))
        // A link never swallows an angle bracket or a quote.
        assertEquals("<https://a.example/x>\\<b\\>", markdownText("https://a.example/x<b>"))
    }

    @Test
    fun aRuleOutsideTheCatalogKeepsOnlyItsShortDescription() {
        assertEquals("", sarifRuleHelp("NOT_A_RULE"))
        val rule = rules(renderSarif(listOf(ScanHit("a.kt", 1, 1, "NOT_A_RULE", "d")))).getValue("NOT_A_RULE")
        assertNull(rule["help"]); assertNull(rule["fullDescription"]); assertNull(rule["helpUri"])
        assertEquals("NOT_A_RULE", rule.text("shortDescription"))
    }

    @Test
    fun theHelpIsWrittenOncePerRuleNotPerFinding() {
        val sarif = renderSarif((1..200).map { ScanHit("a.kt", it, 1, "AWS_ACCESS_KEY", "d") })
        assertEquals(1, Regex("\"help\":").findAll(sarif).count())
        assertEquals(200, sarifResults(sarif).size)
        assertTrue("no rules without findings", rules(sarif).keys == setOf("AWS_ACCESS_KEY"))
        assertTrue(rules(renderSarif(emptyList())).isEmpty())
    }
}
