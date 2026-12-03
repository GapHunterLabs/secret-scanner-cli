package dev.gaphunter.scannercli

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.PrintStream

/** The remediation catalog (every rule, both languages) and `--explain`. */
class RemediationTest {

    private fun cli(vararg args: String): CliResult {
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        val code = PrintStream(out, true, "UTF-8").use { o -> PrintStream(err, true, "UTF-8").use { e -> cliMain(arrayOf(*args), o, e, false) } }
        return CliResult(code, out.toString("UTF-8"), err.toString("UTF-8"))
    }

    private fun all(): List<Triple<String, Lang, Remediation>> =
        SecretDetector.KINDS.flatMap { k -> Lang.entries.map { l -> Triple(k, l, RemediationCatalog.of(k, l)!!) } }

    // ---- coverage ----

    @Test
    fun everyRuleTheDetectorReportsHasARemediationInEveryLanguage() {
        for (kind in SecretDetector.KINDS) for (lang in Lang.entries) {
            assertNotNull("$kind has no ${lang.code} remediation", RemediationCatalog.of(kind, lang))
        }
        assertEquals("33 rules: 32 exact formats and the name + entropy check", 33, SecretDetector.KINDS.size)
    }

    @Test
    fun theCatalogHasNoRuleTheDetectorDoesNotReport() {
        assertEquals(SecretDetector.KINDS.toSet(), RemediationCatalog.RULE_IDS.toSet())
        assertEquals("no duplicates", RemediationCatalog.RULE_IDS.size, RemediationCatalog.RULE_IDS.toSet().size)
    }

    @Test
    fun anUnknownRuleHasNoRemediation() {
        for (bad in listOf("", " ", "aws_access_key", "AWS", "UNKNOWN_RULE", "GENERIC")) assertNull(bad, RemediationCatalog.of(bad, Lang.EN))
    }

    // ---- content ----

    @Test
    fun everyTextIsFilledInAndEveryRuleHasAtLeastThreeSteps() {
        for ((k, l, r) in all()) {
            val where = "$k/${l.code}"
            for (t in listOf(r.title, r.what, r.risk)) assertTrue("$where: blank text", t.isNotBlank())
            assertTrue("$where: ${r.steps.size} steps", r.steps.size >= 3)
            r.steps.forEach { assertTrue("$where: blank step", it.isNotBlank()) }
            assertFalse("$where: title ends with a period", r.title.endsWith("."))
            assertTrue("$where: title starts lowercase", r.title.first().isUpperCase())
        }
    }

    @Test
    fun noTextHasALongOrMediumDashOrAnInvisibleCharacter() {
        for ((k, l, r) in all()) for (t in listOf(r.title, r.what, r.risk) + r.steps) {
            assertFalse("$k/${l.code}: dash in '$t'", t.contains('\u2014') || t.contains('\u2013'))
            assertFalse("$k/${l.code}: control character", t.any { it < ' ' || it in '\u007f'..'\u009f' || it in '\u200b'..'\u200f' })
        }
    }

    @Test
    fun spanishIsAnActualTranslation() {
        for (k in SecretDetector.KINDS) {
            val en = RemediationCatalog.of(k, Lang.EN)!!
            val es = RemediationCatalog.of(k, Lang.ES)!!
            assertNotEquals("$k: risk not translated", en.risk, es.risk)
            assertNotEquals("$k: what not translated", en.what, es.what)
            assertEquals("$k: same number of steps", en.steps.size, es.steps.size)
            en.steps.zip(es.steps).forEachIndexed { n, (a, b) -> assertNotEquals("$k: step ${n + 1} not translated", a, b) }
            assertEquals("$k: same link in both languages", en.docsUrl, es.docsUrl)
        }
    }

    @Test
    fun providerCredentialsLinkToTheProviderOverHttpsAndOthersHaveNoLink() {
        val noProvider = setOf("JWT", "PRIVATE_KEY", "AGE_SECRET_KEY", "PUTTY_PRIVATE_KEY", "BCRYPT_HASH", SecretDetector.GENERIC_KIND)
        for ((k, l, r) in all()) {
            if (k in noProvider) {
                assertNull("$k/${l.code} has no provider, so no link", r.docsUrl)
                continue
            }
            val url = r.docsUrl
            assertNotNull("$k/${l.code}: no link", url)
            assertTrue("$k: not https: $url", url!!.startsWith("https://"))
            assertFalse("$k: link with a space", url.any { it.isWhitespace() })
            assertTrue("$k/${l.code}: the link is not in any step", r.steps.any { url in it })
        }
    }

    @Test
    fun theLinksPointToEachProvidersOwnDomain() {
        val expected = mapOf(
            "AWS_ACCESS_KEY" to "aws.amazon.com", "GITHUB_TOKEN" to "docs.github.com", "GITHUB_FINE_GRAINED_TOKEN" to "docs.github.com",
            "SLACK_TOKEN" to "slack.dev", "SLACK_WEBHOOK" to "slack.dev", "STRIPE_KEY" to "stripe.com", "OPENAI_API_KEY" to "openai.com",
            "ANTHROPIC_API_KEY" to "claude.com", "HUGGINGFACE_TOKEN" to "huggingface.co", "GROQ_API_KEY" to "groq.com",
            "PERPLEXITY_API_KEY" to "perplexity.ai", "GOOGLE_API_KEY" to "cloud.google.com", "GITLAB_TOKEN" to "gitlab.com",
            "NPM_TOKEN" to "npmjs.com", "PYPI_TOKEN" to "pypi.org", "SENDGRID_API_KEY" to "twilio.com", "SHOPIFY_TOKEN" to "shopify.dev",
            "DIGITALOCEAN_TOKEN" to "digitalocean.com", "DATABRICKS_TOKEN" to "databricks.com", "VAULT_TOKEN" to "hashicorp.com",
            "ATLASSIAN_API_TOKEN" to "atlassian.com", "DOPPLER_TOKEN" to "doppler.com", "LINEAR_API_KEY" to "linear.app",
            "POSTMAN_API_KEY" to "postman.com", "GRAFANA_SERVICE_ACCOUNT_TOKEN" to "grafana.com", "SQUARE_ACCESS_TOKEN" to "squareup.com",
            "AZURE_STORAGE_KEY" to "microsoft.com",
        )
        for ((k, domain) in expected) {
            val host = RemediationCatalog.of(k, Lang.EN)!!.docsUrl!!.removePrefix("https://").substringBefore('/')
            assertTrue("$k: $host is not $domain", host == domain || host.endsWith(".$domain"))
        }
    }

    @Test
    fun theStepsSayThatDeletingTheValueDoesNotUndoALeak() {
        for (k in listOf("AWS_ACCESS_KEY", "PRIVATE_KEY", "SLACK_WEBHOOK", SecretDetector.GENERIC_KIND)) {
            assertTrue(k, RemediationCatalog.of(k, Lang.EN)!!.steps.any { "does not undo the leak" in it })
            assertTrue(k, RemediationCatalog.of(k, Lang.ES)!!.steps.any { "no deshace la filtración" in it })
        }
    }

    // ---- --explain ----

    @Test
    fun explainPrintsTheRuleItsSeverityRiskAndNumberedSteps() {
        val r = cli("--explain", "AWS_ACCESS_KEY")
        assertEquals(r.stderr, 0, r.exitCode)
        assertTrue(r.stdout, r.stdout.startsWith("AWS_ACCESS_KEY (high): An AWS access key ID"))
        assertTrue(r.stdout.contains("Risk: Anyone who can read this file"))
        assertTrue(r.stdout.contains("What to do:\n  1. Revoke or rotate it in AWS now."))
        assertTrue(r.stdout.contains("https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"))
        assertEquals("", r.stderr)
    }

    @Test
    fun explainWorksForEveryRuleInBothLanguagesAndIgnoresCase() {
        for (k in SecretDetector.KINDS) for (lang in Lang.entries) {
            val r = cli("--explain", k.lowercase(), "--lang", lang.code)
            assertEquals("$k/${lang.code}: ${r.stderr}", 0, r.exitCode)
            assertTrue("$k/${lang.code}", r.stdout.startsWith("$k ("))
        }
        val es = cli("--lang", "es", "--explain", "GENERIC_HIGH_ENTROPY")
        assertTrue(es.stdout, es.stdout.contains("(medium)") && es.stdout.contains("Riesgo:") && es.stdout.contains("Qué hacer:"))
    }

    @Test
    fun explainRejectsAnUnknownOrEmptyRuleAndListsTheRules() {
        for (bad in listOf("NOPE", "AWS", " ")) {
            val r = cli("--explain", bad)
            assertEquals(bad, 2, r.exitCode)
            assertTrue(r.stderr, r.stderr.contains("unknown rule") && r.stderr.contains("AWS_ACCESS_KEY, GITHUB_TOKEN"))
        }
        assertEquals("missing value", 2, cli("--explain").exitCode)
        assertEquals("a flag as the value", 2, cli("--explain", "--quiet").exitCode)
        assertEquals("given twice", 2, cli("--explain", "JWT", "--explain", "JWT").exitCode)
    }

    @Test
    fun explainRefusesPathsAndScanOptionsInsteadOfIgnoringThem() {
        val withPath = cli("--explain", "JWT", "src")
        assertEquals(2, withPath.exitCode)
        assertTrue(withPath.stderr, withPath.stderr.contains("takes a rule id, not a path"))
        for (extra in listOf(listOf("--quiet"), listOf("--format", "json"), listOf("--fail-on", "high"), listOf("--dry-run"))) {
            val r = cli("--explain", "JWT", *extra.toTypedArray())
            assertEquals(extra.toString(), 2, r.exitCode)
            assertTrue(r.stderr, r.stderr.contains("--explain takes no other option"))
        }
        assertEquals("the banner flags are harmless", 0, cli("--explain", "JWT", "--no-banner").exitCode)
    }

    @Test
    fun langIsCheckedAndOnlyAppliesToExplain() {
        for (bad in listOf("fr", "EN", "", "en-US")) {
            val r = cli("--explain", "JWT", "--lang", bad)
            assertEquals("'$bad'", 2, r.exitCode)
        }
        val alone = cli("--lang", "es", ".")
        assertEquals(2, alone.exitCode)
        assertTrue(alone.stderr, alone.stderr.contains("--lang applies only to --explain"))
        assertEquals("given twice", 2, cli("--explain", "JWT", "--lang", "es", "--lang", "en").exitCode)
    }
}
