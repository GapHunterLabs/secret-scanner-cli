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
 * The `--explain` hint in the commit message names the command that runs this same tool. Up to 0.4.3 it said
 * `secret-scanner-cli --explain`, which no jar user and no pre-commit framework user had. The end-to-end scripts
 * (hook-e2e.sh, pre-commit-e2e.sh) run the command the real message prints.
 */
class ExplainHintTest {

    private lateinit var dir: File

    @Before
    fun setUp() {
        dir = createTempDirectory(prefix = "explain-").toFile()
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun jar(name: String = "secret-scanner-cli.jar") = SelfArtifact(File(dir, name).absoluteFile, SelfArtifact.Kind.JAR)
    private fun native(name: String = "secret-scanner-cli") = SelfArtifact(File(dir, name).absoluteFile, SelfArtifact.Kind.NATIVE)
    private val home get() = File(dir, "jdk").absolutePath
    private val bin get() = File(home, "bin").absolutePath
    private val sep = File.pathSeparator

    /** How a path is written in POSIX mode: as is when no shell reads any of its characters, else single-quoted. */
    private fun posix(path: String) =
        if (Regex("[A-Za-z0-9._/:+@=,-]+").matches(path)) path else "'" + path.replace("'", "'\\''") + "'"

    @Test
    fun noArtifactKeepsTheGenericName() {
        assertEquals("secret-scanner-cli", explainCommand(null, home, bin, windows = false))
        assertEquals(DEFAULT_EXPLAIN_COMMAND, explainCommand(null, home, bin, windows = true))
    }

    @Test
    fun aJarWithThisJavaOnPathIsJavaDashJar() {
        val a = jar()
        assertEquals("java -jar ${posix(a.file.path)}", explainCommand(a, home, "/usr/bin$sep$bin", windows = false))
    }

    @Test
    fun aJarWithAnotherJavaOnPathNamesThisJvm() {
        val a = jar()
        val expected = posix(File(bin, "java").absolutePath) + " -jar " + posix(a.file.path)
        assertEquals(expected, explainCommand(a, home, "/usr/bin", windows = false))
        assertEquals("an empty PATH", expected, explainCommand(a, home, "", windows = false))
        assertEquals("empty PATH entries", expected, explainCommand(a, home, "$sep$sep", windows = false))
        val onWindows = File(bin, "java.exe").absolutePath.replace('\\', '/') + " -jar " + a.file.path.replace('\\', '/')
        assertEquals(onWindows, explainCommand(a, home, "", windows = true).replace("\"", ""))
    }

    @Test
    fun pathEntriesCompareNormalizedAndOnWindowsWithoutCase() {
        val a = jar()
        assertTrue(explainCommand(a, home, "$bin${File.separator}", windows = false).startsWith("java -jar"))
        assertTrue(explainCommand(a, home, "$bin${File.separator}.", windows = false).startsWith("java -jar"))
        assertTrue(explainCommand(a, home, bin.uppercase(), windows = true).startsWith("java -jar"))
        if (bin.uppercase() != bin) assertFalse(explainCommand(a, home, bin.uppercase(), windows = false).startsWith("java -jar"))
    }

    @Test
    fun aBlankJavaHomeIsNeverOnPath() {
        val cmd = explainCommand(jar(), "", "${File("bin").absolutePath}$sep${File("/bin").absolutePath}", windows = false)
        assertFalse(cmd, cmd.startsWith("java "))
    }

    /** A relative entry resolves against the directory the command is typed in, which is not known here. */
    @Test
    fun aRelativePathEntryNeverVouchesForJava() {
        val cwd = File("").absolutePath
        val a = jar()
        assertFalse(explainCommand(a, cwd, "bin", windows = false).startsWith("java "))
        assertFalse(explainCommand(a, cwd, "bin", windows = true).startsWith("java "))
        assertTrue("the same directory written absolute", explainCommand(a, cwd, File(cwd, "bin").path, windows = false).startsWith("java -jar"))
    }

    @Test
    fun aNativeExecutableIsItsPath() {
        val a = native()
        assertEquals(posix(a.file.path), explainCommand(a, home, bin, windows = false))
    }

    /** Git Bash runs Git hooks and reads `\` as an escape: on Windows every path is written with `/`. */
    @Test
    fun onWindowsPathsUseForwardSlashes() {
        val a = SelfArtifact(File("C:\\Users\\dev\\.cache\\pre-commit\\repo1\\secret-scanner-cli.jar"), SelfArtifact.Kind.JAR)
        val cmd = explainCommand(a, "C:\\jdk", "C:\\jdk\\bin", windows = true)
        if (File.separatorChar == '\\') {
            assertEquals("java -jar C:/Users/dev/.cache/pre-commit/repo1/secret-scanner-cli.jar", cmd)
        }
        assertFalse(cmd, cmd.contains('\\'))
        val spaced = SelfArtifact(File("C:\\Program Files\\tools\\secret-scanner-cli.exe"), SelfArtifact.Kind.NATIVE)
        val native = explainCommand(spaced, "C:\\jdk", "", windows = true)
        assertTrue(native, native.startsWith("\"") && native.endsWith("\"") && !native.contains('\\'))
    }

    @Test
    fun pathsAShellReadsAreQuotedForThePlatform() {
        val spaced = jar("my tools/secret-scanner-cli.jar")
        assertEquals("java -jar \"${spaced.file.path.replace('\\', '/')}\"", explainCommand(spaced, home, bin, windows = true))
        assertEquals("java -jar '${spaced.file.path}'", explainCommand(spaced, home, bin, windows = false))
        val quote = native("it's/secret-scanner-cli")
        assertEquals("'" + quote.file.path.replace("'", "'\\''") + "'", explainCommand(quote, home, bin, windows = false))
        for (odd in listOf("a\$b", "a;b", "a&b", "a(b)", "a*b", "a~b", "a#b", "a%b", "a!b", "a|b")) {
            val cmd = explainCommand(native("$odd/x"), home, bin, windows = false)
            assertTrue(odd, cmd.startsWith("'") && cmd.endsWith("'"))
        }
        // A path with no character a shell reads stays unquoted.
        val plain = SelfArtifact(File("/opt/tools/secret-scanner-cli"), SelfArtifact.Kind.NATIVE)
        if (File.separatorChar == '/') assertEquals("/opt/tools/secret-scanner-cli", explainCommand(plain, home, bin, windows = false))
        // A backslash is quoted on POSIX, where it is an escape character.
        val back = SelfArtifact(File("/opt/a\\b/x"), SelfArtifact.Kind.NATIVE)
        if (File.separatorChar == '/') assertTrue(explainCommand(back, home, bin, windows = false).startsWith("'"))
    }

    @Test
    fun theStagedMessageUsesTheCommandInBothPlacesAndBothLanguages() {
        val key = Fake.AWS
        val hits = listOf(
            ScanHit("app.env", 1, 9, "AWS_ACCESS_KEY", "", Severity.HIGH, secretLength = 20, secretHead = "AKIA", secretTail = "P8WZ"),
            ScanHit("db.properties", 1, 13, SecretDetector.GENERIC_KIND, "", Severity.MEDIUM, secretLength = 20, secretHead = "Xk9m", secretTail = "7Ba3"),
        )
        val cmd = "java -jar /opt/tools/secret-scanner-cli.jar"
        val en = renderStaged(hits, Severity.HIGH, Lang.EN, View(), cmd)
        assertTrue(en, en.contains("$cmd --explain AWS_ACCESS_KEY lists every step."))
        assertTrue(en, en.contains("$cmd --explain <RULE> lists the steps."))
        val es = renderStaged(hits, Severity.HIGH, Lang.ES, View(), cmd)
        assertTrue(es, es.contains("$cmd --explain AWS_ACCESS_KEY --lang es lista todos los pasos."))
        assertTrue(es, es.contains("$cmd --explain <REGLA> --lang es lista los pasos."))
        assertFalse("the key is never printed in full", en.contains(key) || es.contains(key))
        val plain = renderStaged(hits, Severity.HIGH, Lang.EN)
        assertTrue(plain.contains("secret-scanner-cli --explain AWS_ACCESS_KEY lists every step."))
    }

    @Test
    fun controlCharactersInThePathAreEscapedInTheMessage() {
        val hits = listOf(ScanHit("app.env", 1, 9, "AWS_ACCESS_KEY", "", Severity.HIGH, secretLength = 20, secretHead = "AKIA", secretTail = "P8WZ"))
        val text = renderStaged(hits, Severity.HIGH, Lang.EN, View(), "java -jar '/tmp/\u001b[31mx/secret-scanner-cli.jar'")
        assertFalse("no raw escape character", text.contains('\u001b'))
    }
}
