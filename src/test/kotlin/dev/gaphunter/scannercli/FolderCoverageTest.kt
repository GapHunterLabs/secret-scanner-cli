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
 * A folder scan reads every file that is not binary by definition, so it reads what `--staged` and the agent hook
 * read. Up to 0.5.0 it read a list of source and configuration extensions only, and a key in `config.txt`, `main.tf`,
 * a `Dockerfile` or `id_rsa` stopped a commit but passed the Action.
 */
class FolderCoverageTest {

    private lateinit var root: File

    @Before
    fun setUp() {
        root = createTempDirectory(prefix = "coverage-").toFile()
    }

    @After
    fun tearDown() {
        root.deleteRecursively()
    }

    private fun write(path: String, text: String): File =
        File(root, path).apply { parentFile.mkdirs(); writeText(text) }

    private fun writeBytes(path: String, bytes: ByteArray): File =
        File(root, path).apply { parentFile.mkdirs(); writeBytes(bytes) }

    private fun scan(options: ScanOptions = ScanOptions(), stats: ScanStats = ScanStats()): List<ScanHit> =
        Scanner.scanAll(listOf(root to ""), options, stats)

    /** Names a folder scan never opened up to 0.5.0. */
    private val formerlyUnread = listOf(
        "config.txt", "README.md", "main.tf", "vars.tfvars", "Dockerfile", "Makefile", "LICENSE", "deploy.ps1",
        "run.bat", "schema.sql", "App.vue", "notebook.ipynb", "app.js.map", "settings.local", ".npmrc", "values.hcl",
    )

    @Test
    fun anExactFormatIsFoundInFilesOutsideTheOldExtensionList() {
        for (name in formerlyUnread) write(name, "key \"${Fake.AWS}\"\n")
        val found = scan().map { it.file }.sorted()
        assertEquals(formerlyUnread.sorted(), found)
    }

    @Test
    fun privateKeysAreFoundInKeyFilesWithAndWithoutExtension() {
        val names = listOf("id_rsa", "id_ed25519", "server.pem", "server.key", "tls.crt.key")
        for (name in names) write(name, "${Fake.PEM}\nMIIEsynthetic\n")
        write("putty.ppk", "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n")
        val hits = scan()
        assertEquals(names.sorted(), hits.filter { it.kind == "PRIVATE_KEY" }.map { it.file }.sorted())
        assertEquals(listOf("putty.ppk"), hits.filter { it.kind == "PUTTY_PRIVATE_KEY" }.map { it.file })
    }

    /** The same file gives the same findings whether a folder scan or `--staged` (a blob from the index) reads it. */
    @Test
    fun aFolderScanAndTheStagedPathAgreeOnEveryFormerlyUnreadName() {
        for (name in formerlyUnread) {
            root.listFiles()!!.forEach { it.deleteRecursively() }
            val text = "token: \"${Fake.GITHUB}\"\naws ${Fake.AWS}\n"
            write(name, text)
            val folder = scan().map { it.kind to it.line }
            val staged = Scanner.scanBlob(text.toByteArray(), name, name, ScanOptions(), ScanStats()).map { it.kind to it.line }
            assertEquals(name, staged, folder)
            assertEquals(name, 2, folder.size)
        }
    }

    @Test
    fun binaryFormatsAreNotOpenedAndNotListed() {
        // Text content on purpose: only the name keeps these files closed.
        // Several dots: only the last extension counts (icon.2x.png, bundle.tar.gz, jquery.min.woff).
        for (name in listOf(
            "logo.png", "PHOTO.JPG", "lib.jar", "font.woff2", "report.pdf", "data.zip", "App.class",
            "icon.2x.png", "bundle.tar.gz", "jquery.min.woff",
        )) {
            write(name, "aws ${Fake.AWS}\n")
        }
        val stats = ScanStats()
        assertEquals(emptyList<ScanHit>(), scan(stats = stats))
        assertEquals(emptyList<String>(), stats.binary)
        assertEquals(0, stats.filesScanned)
    }

    /** Only the last extension counts, and a bare name is not an extension. */
    @Test
    fun aBinaryWordElsewhereInTheNameDoesNotKeepAFileClosed() {
        val names = listOf("png", "logo.png.txt", "archive.zip.bak", "jar", ".png", "notes.pdf.md")
        for (name in names) write(name, "aws ${Fake.AWS}\n")
        // ".png" is a hidden file named png with no extension in the usual sense, but substringAfterLast reads "png":
        // it stays closed, like any file ending in .png.
        val expected = names - ".png"
        assertEquals(expected.sorted(), scan().map { it.file }.sorted())
        assertTrue(Scanner.isScannableName("Dockerfile"))
        assertFalse(Scanner.isScannableName("x.PNG"))
    }

    /** A key store is binary but is itself a secret: it is opened, found binary, skipped and listed. */
    @Test
    fun binaryContentBehindAnyOtherNameIsSkippedAndListed() {
        writeBytes("keystore.jks", byteArrayOf(0xFE.toByte(), 0xED.toByte(), 0, 0, 0, 2) + Fake.AWS.toByteArray())
        writeBytes("blob.dat", byteArrayOf(1, 0, 2, 0) + Fake.AWS.toByteArray())
        val stats = ScanStats()
        assertEquals(emptyList<ScanHit>(), scan(stats = stats))
        assertEquals(listOf("blob.dat", "keystore.jks"), stats.binary.sorted())
    }

    /** Reading more files adds no unquoted guesses: `KEY=value` without quotes counts only in configuration files. */
    @Test
    fun theUnquotedRuleStaysOffInTheNewlyReadFiles() {
        for (name in listOf("notes.txt", "README.md", "main.tf", "Dockerfile", "schema.sql")) {
            write(name, "API_TOKEN=${Fake.GENERIC}\n")
        }
        assertEquals(emptyList<ScanHit>(), scan())
        write(".env.local", "API_TOKEN=${Fake.GENERIC}\n")
        assertEquals(listOf(".env.local"), scan().map { it.file })
    }

    /** A quoted assignment is read as in source code, and templates and lock files keep the guess off. */
    @Test
    fun quotedGuessesFollowTheSameRulesAsSourceCode() {
        write("README.md", "api_token = \"${Fake.GENERIC}\"\n")
        write("config.txt.example", "api_token = \"${Fake.GENERIC}\"\n")
        write("yarn.lock", "api_token \"${Fake.GENERIC}\"\n")
        assertEquals(listOf("README.md" to "GENERIC_HIGH_ENTROPY"), scan().map { it.file to it.kind })
    }

    @Test
    fun skippedFoldersAndExclusionsStillApplyToTheNewFiles() {
        write("node_modules/pkg/config.txt", "aws ${Fake.AWS}\n")
        // The IDE sandbox of the IntelliJ Platform Gradle plugin, also when nested in a worktree.
        writeBytes(".intellijPlatform/sandbox/system/caches/names.dat", byteArrayOf(1, 0, 2))
        write("tools/wt/.intellijPlatform/sandbox/config/options/other.xml", "aws ${Fake.AWS}\n")
        write("build/id_rsa", "${Fake.PEM}\n")
        write("docs/guide.md", "aws ${Fake.AWS}\n")
        write("kept.txt", "aws ${Fake.AWS}\n")
        val options = ScanOptions(ignore = IgnoreRules.parse(listOf("docs/"), "test"))
        val stats = ScanStats()
        assertEquals(listOf("kept.txt"), scan(options, stats).map { it.file })
        assertEquals(emptyList<String>(), stats.binary)
    }

    @Test
    fun theSizeLimitAppliesToTheNewFiles() {
        write("big.txt", "x".repeat(2048) + "\naws ${Fake.AWS}\n")
        val stats = ScanStats()
        assertEquals(emptyList<ScanHit>(), scan(ScanOptions(maxFileBytes = 1024), stats))
        assertEquals(listOf("big.txt"), stats.tooLarge)
    }

    @Test
    fun anEmptyFileWithoutExtensionIsReadWithoutFindings() {
        write("EMPTY", "")
        val stats = ScanStats()
        assertEquals(emptyList<ScanHit>(), scan(stats = stats))
        assertEquals(1, stats.filesScanned)
    }
}
