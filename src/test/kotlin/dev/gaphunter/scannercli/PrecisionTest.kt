package dev.gaphunter.scannercli

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import kotlin.io.path.createTempDirectory

/**
 * Precision on real source trees: an unquoted `KEY=value` counts only in configuration and shell files, and the
 * name + entropy heuristic skips minified lines. Found on 184 public repositories, where expressions such as
 * `privateKey = environment("PRIVATE_KEY")` made almost every false positive.
 */
class PrecisionTest {

    private lateinit var root: File

    @Before
    fun setUp() {
        root = createTempDirectory(prefix = "precision-").toFile()
    }

    @After
    fun tearDown() {
        root.deleteRecursively()
    }

    private fun hits(name: String, text: String): List<ScanHit> {
        root.listFiles()!!.forEach { it.deleteRecursively() }
        File(root, name).writeText(text)
        return Scanner.scan(root)
    }

    private val v = Fake.GENERIC

    @Test
    fun expressionsInSourceCodeAreNotValues() {
        assertEquals(0, hits("build.gradle.kts", "    privateKey = environment(\"PRIVATE_KEY\")\n    password = providers.gradleProperty(\"PASS\").get()\n").size)
        assertEquals(0, hits("app.py", "password = os.getenv(\"DB_PASSWORD\")\napi_key = settings.API_KEY_FROM_VAULT\n").size)
        assertEquals(0, hits("App.java", "this.privateKey = options.getPrivateKeyValue();\n").size)
        assertEquals(0, hits("app.kt", "val token = $v\n").size)
    }

    @Test
    fun quotedSecretsInSourceCodeAreStillFound() {
        assertEquals(1, hits("app.py", "password = \"$v\"\n").size)
        assertEquals(1, hits("App.kt", "val apiToken = \"$v\"\n").size)
        assertEquals(1, hits("config.js", "const config = { secret: '$v' };\n").size)
    }

    @Test
    fun unquotedValuesStillCountInConfigurationAndShellFiles() {
        for (name in listOf(".env", "app.properties", "settings.ini", "app.cfg", "nginx.conf", "config.toml", "values.yaml", "values.yml", "deploy.sh", "run.bash")) {
            val line = if (name.endsWith(".yaml") || name.endsWith(".yml")) "api_token: $v\n" else if (name.endsWith("sh")) "export API_TOKEN=$v\n" else "API_TOKEN=$v\n"
            assertEquals(name, 1, hits(name, line).size)
        }
        assertTrue(Scanner.allowsUnquotedValues("X.ENV"))
        assertFalse(Scanner.allowsUnquotedValues("build.gradle.kts"))
        assertFalse(Scanner.allowsUnquotedValues("Makefile"))
    }

    /** A file named on the command line is read whatever its extension; a dotenv variant there keeps the unquoted rule. */
    @Test
    fun dotenvVariantsNamedOnTheCommandLineStillCount() {
        for (name in listOf(".env.local", ".env.production", ".ENV.Staging", "docker.env.prod")) {
            root.listFiles()!!.forEach { it.deleteRecursively() }
            val file = File(root, name).apply { writeText("API_TOKEN=$v\n") }
            assertEquals(name, 1, Scanner.scan(file).size)
        }
        val source = File(root, "environment.ts").apply { writeText("token = $v\n") }
        assertEquals("a named source file keeps the quoted-only rule", 0, Scanner.scan(source).size)
        for (name in listOf("environment.ts", "env.kt", "dotenv.js", "my.envelope", ".envrc.py")) {
            assertFalse(name, Scanner.allowsUnquotedValues(name))
        }
        assertEquals(0, hits("environment.ts", "token = $v\n").size)
    }

    @Test
    fun theHeuristicSkipsMinifiedLinesButExactFormatsDoNot() {
        fun line(total: Int, payload: String) = "var a='" + "x".repeat(total - payload.length - 9) + "';" + payload
        val atLimit = line(Scanner.MAX_HEURISTIC_LINE, "p={password:\"$v\"}")
        assertEquals(Scanner.MAX_HEURISTIC_LINE, atLimit.length)
        assertEquals("a line exactly at the limit is still checked", 1, hits("a.js", atLimit + "\n").size)
        val over = line(Scanner.MAX_HEURISTIC_LINE + 1, "p={password:\"$v\"}")
        assertEquals("one character over: minified, the guess is skipped", 0, hits("a.js", over + "\n").size)
        val token = line(Scanner.MAX_HEURISTIC_LINE + 500, "t=\"${Fake.GITHUB}\"")
        assertEquals("exact formats are searched on every line", listOf("GITHUB_TOKEN"), hits("a.js", token + "\n").map { it.kind })
    }
}
