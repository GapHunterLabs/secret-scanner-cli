package dev.gaphunter.scannercli

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import kotlin.io.path.createTempDirectory

/**
 * 0.4.2: a folder scan reads dotenv variants (`.env.local`...), and the name + entropy guess no longer reports
 * code that reads a variable, schema pointers, other references and made-up values spelled out in words. The
 * false-positive shapes come from two public repositories (223 guesses, 127 of them `ENV['X']`-style reads).
 */
class NoiseAndDotenvTest {

    private lateinit var root: File

    @Before
    fun setUp() {
        root = createTempDirectory(prefix = "noise-").toFile()
    }

    @After
    fun tearDown() {
        root.deleteRecursively()
    }

    private val v = Fake.GENERIC

    private fun write(path: String, text: String): File =
        File(root, path).apply { parentFile.mkdirs(); writeText(text) }

    private fun scanFolder(): List<ScanHit> = Scanner.scan(root)

    private fun guess(key: String, value: String) = CredentialHeuristic.credentialName(key, value)

    // --- dotenv variants in a folder scan ---

    @Test
    fun aFolderScanReadsDotenvVariants() {
        val names = listOf(".env.local", ".env.production", ".env.development.local", ".ENV.Staging", "docker.env.prod", ".env.bak", ".envrc")
        for (name in names) {
            root.listFiles()!!.forEach { it.deleteRecursively() }
            write("app/$name", "export API_TOKEN=$v\n")
            assertEquals(name, listOf(SecretDetector.GENERIC_KIND), scanFolder().map { it.kind })
        }
    }

    @Test
    fun exactFormatsAreFoundInADotenvVariantInAFolder() {
        write(".env.local", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        assertEquals(listOf("AWS_ACCESS_KEY"), scanFolder().map { it.kind })
    }

    /** A template keeps the guess off, as before; an exact format in it is still a leak. */
    @Test
    fun dotenvTemplatesReportExactFormatsOnly() {
        for (name in listOf(".env.example", ".env.sample", ".env.template", ".env.dist")) {
            root.listFiles()!!.forEach { it.deleteRecursively() }
            write(name, "API_TOKEN=$v\nAWS_ACCESS_KEY_ID=${Fake.AWS}\n")
            assertEquals(name, listOf("AWS_ACCESS_KEY"), scanFolder().map { it.kind })
        }
    }

    @Test
    fun namesThatOnlyLookLikeDotenvAreReadWithoutTheUnquotedRule() {
        // Since every file is read, these names are opened too; they are still not dotenv files, so an unquoted
        // `KEY=value` in them is not a finding.
        for (name in listOf("env.local", "my.envelope", ".environment", ".envrc.bak2", "environment", "README", ".envrcx")) {
            assertTrue(name, Scanner.isScannableName(name))
            assertFalse(name, Scanner.allowsUnquotedValues(name))
        }
        write("env.local", "API_TOKEN=$v\n")
        write("my.envelope", "API_TOKEN=$v\n")
        assertEquals(0, scanFolder().size)
        assertTrue(Scanner.isScannableName("app.KT"))
        assertTrue(Scanner.allowsUnquotedValues(".env"))
    }

    @Test
    fun dotenvVariantsInSkippedOrExcludedFoldersStayUnread() {
        write("node_modules/pkg/.env.local", "API_TOKEN=$v\n")
        write("build/.env.production", "API_TOKEN=$v\n")
        assertEquals(0, scanFolder().size)
        val stats = ScanStats()
        val options = ScanOptions(maxFileBytes = 0, ignore = IgnoreRules.parse(listOf(".env.*"), "test"))
        write(".env.local", "API_TOKEN=$v\n")
        assertEquals(0, Scanner.scanAll(listOf(root to ""), options, stats).size)
        assertEquals(1, stats.excluded)
    }

    @Test
    fun aBinaryDotenvVariantIsSkippedAndListed() {
        File(root, ".env.gpg").writeBytes(byteArrayOf(0x85.toByte(), 0x01, 0x0C, 0x00, 0x03, 0x41, 0x00))
        val stats = ScanStats()
        assertEquals(0, Scanner.scanAll(listOf(root to ""), ScanOptions(maxFileBytes = 0), stats).size)
        assertEquals(listOf(".env.gpg"), stats.binary)
    }

    @Test
    fun dryRunListsDotenvVariants() {
        write(".env.local", "x\n")
        write("a.kt", "x\n")
        write("notes.txt", "x\n")
        write("logo.png", "x\n")
        val seen = mutableListOf<String>()
        Scanner.walk(root, "", ScanOptions(maxFileBytes = 0), ScanStats()) { _, display -> seen += display }
        // Every file but a binary format, which --dry-run does not list either.
        assertEquals(listOf(".env.local", "a.kt", "notes.txt"), seen.sorted())
    }

    // --- code that reads a variable ---

    @Test
    fun variableReadsAreNotSecrets() {
        val reads = listOf(
            "ENV['DIGITALOCEAN_TOKEN']", "ENV[\"API_TOKEN\"]", "os.environ[\"TWITTER_CONSUMER_SECRET\"]",
            "os.getenv(\"DB_SECRET\")", "System.getenv(\"API_TOKEN\")", "std::env::var(\"API_TOKEN\")",
            "ENV.fetch('API_TOKEN')", "process.env.API_TOKEN", "import.meta.env.VITE_API_KEY", "Deno.env.get(\"TOKEN\")",
            "ENV['API_TOKEN'],", "os.environ['A_B.C-D'];", "getenv('API_TOKEN','x1Y2')",
        )
        for (read in reads) {
            assertTrue(read, CredentialHeuristic.isVariableRead(read))
            assertNull(read, guess("api_token", read))
        }
    }

    @Test
    fun variableReadsInConfigurationFilesAreNotReported() {
        write("spec.yaml", "      token = ENV['DIGITALOCEAN_TOKEN']\n      consumer_secret = os.environ[\"TWITTER_CONSUMER_SECRET\"]\n")
        write("tweet.yml", "          client_secret=consumer_secret,\n")
        assertEquals(0, scanFolder().size)
    }

    /** Close to a read, but not one: the name is not a quoted identifier, or something follows it. */
    @Test
    fun valuesThatOnlyResembleAReadAreStillChecked() {
        val notReads = listOf(
            "ENV[$v]", "ENV['$v'", "ENV['A']$v", "Xk9(\"Q2pL8vRnZ4\")w", "a['b']['c']x9Z",
            "9ENV['API_TOKEN']", "ENV['9API_TOKEN']", "ENV['API TOKEN']", "process.env.",
        )
        for (value in notReads) assertFalse(value, CredentialHeuristic.isVariableRead(value))
        assertNotNull(guess("api_token", "ENV['A']$v"))
        assertNotNull(guess("api_token", "ENV[$v]"))
    }

    // --- references ---

    @Test
    fun referencesAreNotSecrets() {
        val refs = listOf(
            "#/components/schemas/Token", "#/components/securitySchemes/BearerAuth", "#/definitions/Password_v2",
            "{access_token}", "{api.key-name}", "\$\$MOCK_API_KEY", "\${{ secrets.API_TOKEN }}", "\${{secrets.API_TOKEN}}",
        )
        for (ref in refs) {
            assertTrue(ref, CredentialHeuristic.isReference(ref))
            assertNull(ref, guess("api_token", ref))
        }
        write("api.yaml", "  token: \"#/components/schemas/Token\"\n  password: '#/components/schemas/PasswordFieldField'\n")
        write("run.yaml", "  Authorization: Bearer {access_token}\n  apiKey: \"\$\$MOCK_API_KEY\"\n")
        assertEquals(0, scanFolder().size)
    }

    @Test
    fun valuesThatOnlyStartLikeAReferenceAreStillChecked() {
        for (value in listOf("#$v", "#/$v x", "{$v", "{${v}}x", "\$\$\$X9kq", "#/a//b", "#/")) {
            assertFalse(value, CredentialHeuristic.isReference(value))
        }
        assertNotNull(guess("api_token", "#$v"))
        assertNotNull(guess("api_token", "{$v"))
    }

    // --- values spelled out in words ---

    @Test
    fun spelledOutValuesAreNotSecrets() {
        val made = listOf(
            "room-token-123", "telegram-v1-bot-token", "feishu-v1-app-secret", "sk-v1-test-global", "MTIzNDU2.fake.hmac",
            "c-real_callback_token_LEAKED", "c-REDACTED_CALLBACK_TOKEN", "sk-my-secret-api-key-12345", "my_iterable_api_key",
        )
        for (value in made) assertNull(value, guess("api_token", value))
        write("tests.toml", "bot_token = \"discord-v1-bot-token\"\n")
        write("mod.rs", "let token = \"MTIzNDU2.fake.hmac\";\n")
        assertEquals(0, scanFolder().size)
    }

    /** Password words are not markers: a chosen password can spell words and still be real. */
    @Test
    fun passwordsMadeOfWordsAreStillReported() {
        assertNotNull(guess("db_password", "Summer-Password-2024"))
        assertNotNull(guess("db_password", "Winter_Pass_99"))
        assertFalse(CredentialHeuristic.isSpelledOut("Summer-Password-2024"))
    }

    /** A generated part longer than the limit keeps the value reported, marker word or not. */
    @Test
    fun spelledOutPartLengthBoundary() {
        val max = CredentialHeuristic.SPELLED_OUT_MAX_PART
        val atLimit = "token-" + "a8F3k2B9x1Q7m".take(max)
        val over = "token-" + "a8F3k2B9x1Q7m".take(max + 1)
        assertTrue(atLimit, CredentialHeuristic.isSpelledOut(atLimit))
        assertFalse(over, CredentialHeuristic.isSpelledOut(over))
        assertNotNull("a Notion-style secret_ + random part is reported", guess("notion_token", "secret_" + "Xk9mQ2pL8vRnZ4wT7Ba3cD5eF"))
        assertNotNull(guess("api_token", over))
    }

    @Test
    fun spelledOutNeedsAMarkerWordAndCleanParts() {
        for (value in listOf("token", "abc-def-123", "token--a1", "token-a1-", "-token-a1", "token-a1!", "tökén-a1b", "TOKEN")) {
            assertFalse(value, CredentialHeuristic.isSpelledOut(value))
        }
        assertTrue(CredentialHeuristic.isSpelledOut("TOKEN_A1"))
        assertTrue(CredentialHeuristic.isSpelledOut("Api.Key.42"))
        // Not a marker: a value with no marker word keeps the old checks.
        assertNotNull(guess("api_token", "prod-a8f3k-9x1qz-Q7mB2"))
    }

    // --- length limit of the structured shapes (stack safety) ---

    @Test
    fun structuredShapesStopAtTheirLengthLimit() {
        val max = CredentialHeuristic.MAX_STRUCTURED_REFERENCE
        fun pointer(len: Int) = "#/" + "a/".repeat((len - 3) / 2) + "a".repeat(len - 2 - ((len - 3) / 2) * 2)
        fun read(len: Int) = "a" + ".a".repeat((len - 7) / 2) + "x".repeat(len - 6 - ((len - 7) / 2) * 2) + "['B']"
        for ((len, expected) in listOf(max to true, max + 1 to false)) {
            val p = pointer(len)
            assertEquals(len, p.length)
            assertEquals("pointer of $len", expected, CredentialHeuristic.isReference(p))
            val r = read(len)
            assertEquals(len, r.length)
            assertEquals("read of $len", expected, CredentialHeuristic.isVariableRead(r))
        }
    }

    @Test
    fun megabyteValuesInTheNewShapesDoNotOverflowTheStack() {
        val n = 1_000_000
        for (value in listOf("#/" + "a/".repeat(n / 2) + "a", "a" + ".a".repeat(n / 2) + "['B']", "a" + "::a".repeat(n / 3) + "(\"B\")",
            "token" + "-a1".repeat(n / 3), "\${{" + "a".repeat(n) + "}}", "{" + "a".repeat(n) + "}")) {
            guess("api_token", value)  // must return, whatever it decides
            CredentialHeuristic.isReference(value)
            CredentialHeuristic.isVariableRead(value)
        }
        write("big.yaml", "api_token: #/" + "a/".repeat(n / 2) + "a\n")
        scanFolder()
    }

    // --- the old behavior holds ---

    @Test
    fun realLookingValuesAreStillReported() {
        assertEquals(1, guess("api_token", v)?.let { 1 } ?: 0)
        write("app.py", "password = \"$v\"\n")
        write(".env", "API_TOKEN=$v\n")
        write("values.yaml", "api_token: $v\n")
        assertEquals(3, scanFolder().size)
    }

    @Test
    fun aTrailingCommaOnlyStripsForIdentifiers() {
        assertNull(guess("client_secret", "consumer_secret,"))
        assertNull(guess("client_secret", "consumer_secret;"))
        assertNotNull(guess("client_secret", "$v,"))
    }
}
