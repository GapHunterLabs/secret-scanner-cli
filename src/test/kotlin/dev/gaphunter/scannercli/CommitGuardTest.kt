package dev.gaphunter.scannercli

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.util.concurrent.TimeUnit
import kotlin.io.path.createTempDirectory

/** `--staged` against real Git repositories, and the pre-commit hook installer. */
class CommitGuardTest {

    private lateinit var tmp: File
    private lateinit var repo: File
    private lateinit var noHooks: File

    @Before
    fun setUp() {
        tmp = createTempDirectory(prefix = "guard-").toFile().canonicalFile
        repo = File(tmp, "repo").also { it.mkdirs() }
        noHooks = File(tmp, "no-hooks").also { it.mkdirs() }
        git("init", "-q")
        git("config", "core.autocrlf", "false")
    }

    @After
    fun tearDown() {
        tmp.deleteRecursively()
    }

    /** Runs git in [dir] with a fixed identity, no signing, and no hooks from the user's own configuration. */
    private fun git(vararg args: String, dir: File = repo, input: ByteArray? = null): String {
        val cmd = listOf("git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
            "-c", "core.hooksPath=${noHooks.path}") + args
        val p = ProcessBuilder(cmd).directory(dir).redirectErrorStream(true).start()
        if (input != null) p.outputStream.use { it.write(input) } else p.outputStream.close()
        val out = p.inputStream.readBytes().toString(Charsets.UTF_8)
        assertTrue("git ${args.toList()} timed out", p.waitFor(60, TimeUnit.SECONDS))
        if (p.exitValue() != 0) fail("git ${args.toList()} failed: $out")
        return out.trim()
    }

    private fun write(path: String, text: String): File = File(repo, path).also { it.parentFile.mkdirs(); it.writeText(text) }

    private fun cli(vararg args: String, dir: File = repo): CliResult {
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        val code = PrintStream(out, true, "UTF-8").use { o -> PrintStream(err, true, "UTF-8").use { e -> cliMain(arrayOf(*args), o, e, false, dir) } }
        return CliResult(code, out.toString("UTF-8"), err.toString("UTF-8"))
    }

    private fun assertNoFullSecret(r: CliResult, vararg secrets: String) {
        for (s in secrets) assertFalse("full secret printed", r.stdout.contains(s) || r.stderr.contains(s))
    }

    // ---- what is scanned: the index, not the working tree ----

    @Test
    fun aStagedSecretStopsTheCommitEvenIfTheFileWasCleanedAfterStaging() {
        write(".env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        git("add", ".env")
        write(".env", "AWS_ACCESS_KEY_ID=\${AWS_ACCESS_KEY_ID}\n")  // working tree clean, index still has the key
        val r = cli("--staged")
        assertEquals(r.stderr, 1, r.exitCode)
        assertTrue(r.stdout, r.stdout.startsWith("secret-scanner-cli: this commit was stopped. 1 secret in the staged files:"))
        assertTrue(r.stdout, r.stdout.contains(".env:1:19  AWS_ACCESS_KEY (high)  AKIA...8WZ8K".replace("8WZ8K", Fake.AWS.takeLast(4))))
        assertTrue(r.stdout.contains("It is not in Git history yet"))
        assertTrue(r.stdout.contains("git add -- .env"))
        assertTrue(r.stdout.contains("https://docs.aws.amazon.com/"))
        assertNoFullSecret(r, Fake.AWS)
    }

    @Test
    fun aSecretOnlyInTheWorkingTreeIsNotPartOfTheCommit() {
        write("app.properties", "name=demo\n")
        git("add", "app.properties")
        git("commit", "-q", "-m", "first")
        write("app.properties", "token=${Fake.GITHUB}\n")  // modified, not staged
        val r = cli("--staged")
        assertEquals(r.stdout + r.stderr, 0, r.exitCode)
        assertEquals("secret-scanner-cli: no secrets in the staged files", r.stdout.trim())
    }

    @Test
    fun nothingStagedIsACleanRun() {
        val r = cli("--staged")
        assertEquals(0, r.exitCode)
        assertTrue(r.stdout.contains("no secrets in the staged files"))
    }

    @Test
    fun aDeletionIsNotScannedAndARenameIsScannedUnderItsNewPath() {
        write("old.env", "KEY=${Fake.AWS}\n")
        git("add", "old.env")
        git("commit", "-q", "-m", "with a key")
        git("rm", "-q", "old.env")
        assertEquals("deleting the file removes the key from the commit", 0, cli("--staged").exitCode)
        git("reset", "-q", "--hard")
        git("mv", "old.env", "new.env")
        val r = cli("--staged")
        assertEquals(1, r.exitCode)
        assertTrue(r.stdout, r.stdout.contains("new.env:1:"))
        assertFalse(r.stdout.contains("old.env"))
    }

    @Test
    fun stagedFilesAreScannedWhateverTheirExtensionOrFolder() {
        // A folder scan reads only known extensions and skips node_modules; a commit is what leaks, so --staged reads both.
        write(".env.local", "STRIPE=${Fake.STRIPE}\n")
        write("node_modules/pkg/config.txt", "token ${Fake.GITHUB}\n")
        git("add", "-f", ".env.local", "node_modules/pkg/config.txt")
        val r = cli("--staged")
        assertEquals(1, r.exitCode)
        assertTrue(r.stdout, r.stdout.contains(".env.local:1:") && r.stdout.contains("node_modules/pkg/config.txt:1:"))
        assertTrue(r.stdout.contains("2 secrets"))
    }

    @Test
    fun binaryAndOversizedFilesAreSkippedAndListed() {
        File(repo, "blob.env").writeBytes(byteArrayOf(0, 1, 2, 0) + "KEY=${Fake.AWS}".toByteArray())
        write("big.env", "KEY=${Fake.AWS}\n" + "x".repeat(2 * 1024 * 1024))
        git("add", "blob.env", "big.env")
        val r = cli("--staged", "--max-file-size", "1")
        assertEquals(r.stdout + r.stderr, 0, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("skipped 1 file(s) over the size limit: big.env"))
        assertTrue(r.stderr, r.stderr.contains("skipped 1 binary file(s) with a text extension: blob.env"))
    }

    @Test
    fun symlinksAndSubmodulesInTheIndexAreNotRead() {
        // Built straight in the index, so the test needs no symlink support from the file system.
        val blob = git("hash-object", "-w", "--stdin", input = "KEY=${Fake.AWS}\n".toByteArray())
        git("update-index", "--add", "--cacheinfo", "120000,$blob,link.env")
        write("a.txt", "x\n")
        git("add", "a.txt")
        git("commit", "-q", "-m", "c")
        val commit = git("rev-parse", "HEAD")
        git("update-index", "--add", "--cacheinfo", "160000,$commit,sub")
        val r = cli("--staged")
        assertEquals(r.stdout + r.stderr, 0, r.exitCode)
    }

    @Test
    fun pathsWithSpacesAndNonAsciiCharactersAreReportedAsIs() {
        write("dir con espacio/clé.env", "KEY=${Fake.AWS}\n")
        git("add", ".")
        val r = cli("--staged")
        assertEquals(1, r.exitCode)
        assertTrue(r.stdout, r.stdout.contains("dir con espacio/clé.env:1:"))
        assertTrue(r.stdout, r.stdout.contains("git add -- \"dir con espacio/clé.env\""))
    }

    // ---- configuration ----

    @Test
    fun scannerignoreAtTheRepositoryRootAppliesToFilesAndFoldersEvenFromASubdirectory() {
        write(".scannerignore", "fixtures/\nsecrets.env\n")
        write("fixtures/deep/app.env", "KEY=${Fake.AWS}\n")
        write("secrets.env", "KEY=${Fake.AWS}\n")
        write("src/real.env", "KEY=${Fake.GITHUB}\n")
        git("add", ".")
        val sub = File(repo, "src")
        val r = cli("--staged", dir = sub)
        assertEquals(1, r.exitCode)
        assertTrue(r.stdout, r.stdout.contains("src/real.env:1:"))
        assertFalse(r.stdout, r.stdout.contains("fixtures/") || r.stdout.contains("secrets.env"))
    }

    @Test
    fun byDefaultOnlyExactFormatsBlockAndTheNameAndEntropyGuessIsReported() {
        write("db.properties", "db.password=${Fake.GENERIC}\n")
        git("add", ".")
        val r = cli("--staged")
        assertEquals(r.stdout, 0, r.exitCode)
        assertTrue(r.stdout, r.stdout.startsWith("secret-scanner-cli: the commit can go ahead, but 1 value looks like a secret:"))
        assertTrue(r.stdout.contains("GENERIC_HIGH_ENTROPY (medium)"))
        assertTrue(r.stdout.contains("git commit --amend"))
        assertEquals("--fail-on all blocks it", 1, cli("--staged", "--fail-on", "all").exitCode)
        write(".secret-scanner.json", "{\"failOn\": \"medium\"}")
        assertEquals("so does failOn in the configuration", 1, cli("--staged").exitCode)
        assertEquals("and --no-fail lets everything through", 0, cli("--staged", "--no-fail").exitCode)
        assertNoFullSecret(r, Fake.GENERIC)
    }

    @Test
    fun blockingAndReportedFindingsAreShownSeparately() {
        write("a.env", "KEY=${Fake.AWS}\n")
        write("db.properties", "db.password=${Fake.GENERIC}\n")
        git("add", ".")
        val r = cli("--staged")
        assertEquals(1, r.exitCode)
        val stopped = r.stdout.indexOf("this commit was stopped. 1 secret")
        val also = r.stdout.indexOf("Also found, not blocking the commit (1 value):")
        assertTrue(r.stdout, stopped >= 0 && also > stopped)
        assertEquals("the guidance block is for the blocking rule only", 1, Regex("(?m)^AWS_ACCESS_KEY: ").findAll(r.stdout).count())
        assertFalse(Regex("(?m)^GENERIC_HIGH_ENTROPY: ").containsMatchIn(r.stdout))
    }

    @Test
    fun oneGuidanceBlockPerRuleListingEveryFile() {
        write("a.env", "KEY=${Fake.AWS}\n")
        write("b.env", "KEY=${Fake.AWS}\nOTHER=${Fake.AWS}\n")
        git("add", ".")
        val r = cli("--staged")
        assertTrue(r.stdout, r.stdout.contains("3 secrets"))
        assertEquals(1, Regex("(?m)^AWS_ACCESS_KEY: ").findAll(r.stdout).count())
        assertTrue(r.stdout, r.stdout.contains("git add -- a.env b.env"))
    }

    @Test
    fun spanishOutputAndJsonOutput() {
        write(".env", "KEY=${Fake.AWS}\n")
        git("add", ".")
        val es = cli("--staged", "--lang", "es")
        assertEquals(1, es.exitCode)
        assertTrue(es.stdout, es.stdout.startsWith("secret-scanner-cli: se detuvo este commit. 1 secreto en los cambios preparados:"))
        assertTrue(es.stdout.contains("Todavía no está en el historial de Git"))
        val json = cli("--staged", "--format", "json")
        assertEquals(1, json.exitCode)
        assertTrue(json.stdout, json.stdout.contains("\"file\": \".env\"") && json.stdout.contains("\"rule\": \"AWS_ACCESS_KEY\""))
        assertNoFullSecret(es, Fake.AWS)
        assertNoFullSecret(json, Fake.AWS)
    }

    @Test
    fun disabledRulesAreRespected() {
        write(".env", "KEY=${Fake.AWS}\n")
        write(".secret-scanner.json", "{\"disableRules\": [\"AWS_ACCESS_KEY\"]}")
        git("add", ".env")
        assertEquals(0, cli("--staged").exitCode)
    }

    // ---- refusals ----

    @Test
    fun stagedOutsideARepositoryStopsWithExit2() {
        val outside = File(tmp, "plain").also { it.mkdirs() }
        val r = cli("--staged", dir = outside)
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("--staged needs a Git working tree"))
    }

    @Test
    fun stagedRefusesPathsAndOptionsThatDoNotApply() {
        for ((args, msg) in listOf(
            listOf("--staged", "src") to "takes no path",
            listOf("--staged", "--dry-run") to "--dry-run does not apply to --staged",
            listOf("--staged", "--follow-external-links") to "does not apply to --staged",
            listOf("--lang", "es", ".") to "--lang applies only to --explain, --staged, --install-hook, --agent-hook, --mcp, --format markdown and --format html",
        )) {
            val r = cli(*args.toTypedArray())
            assertEquals(args.toString(), 2, r.exitCode)
            assertTrue("$args: ${r.stderr}", r.stderr.contains(msg))
        }
    }

    // ---- git output parsing ----

    @Test
    fun rawDiffParsingKeepsRegularFilesAndRejectsAnythingMalformed() {
        val a = "1".repeat(40)
        val b = "2".repeat(40)
        fun raw(vararg parts: String) = parts.joinToString("") { "$it\u0000" }.toByteArray()
        val ok = GitIndex.parseRawDiff(raw(
            ":000000 100644 $a $b A", "x.env",
            ":100644 100755 $a $b M", "run.sh",
            ":100644 120000 $a $b T", "link",
            ":000000 160000 $a $b A", "sub",
            ":000000 100644 $a ${"3".repeat(64)} A", "sha256-repo.env",
        ))
        assertEquals(listOf("x.env", "run.sh", "sha256-repo.env"), ok.map { it.path })
        assertEquals(emptyList<GitIndex.Staged>(), GitIndex.parseRawDiff(ByteArray(0)))
        val bad = listOf(
            raw(":000000 100644 $a $b A"),                   // a path is missing
            ":000000 100644 $a $b A\u0000x".toByteArray(),   // cut inside a path: no final NUL
            raw(":000000 100644 $a $b A", "x.env") + ":000000 100644".toByteArray(),  // cut inside the next entry: even field count
            raw("000000 100644 $a $b A", "x"),               // no leading colon
            raw(":000000 100644 $a A", "x"),                 // too few fields
            raw(":000000 100644 $a zz A", "x"),              // not a blob id
            raw(":000000 100644 $a $b A", ""),               // empty path
        )
        for ((n, input) in bad.withIndex()) {
            try {
                GitIndex.parseRawDiff(input)
                fail("malformed input $n was accepted")
            } catch (e: GitIndex.Failure) {
                // expected
            }
        }
    }

    // ---- the hook installer ----

    private val command = listOf("C:\\Program Files\\Java\\bin\\java.exe", "-jar", "/opt/it's here/scanner.jar", "--staged")

    @Test
    fun shellQuotingSurvivesQuotesSpacesAndWindowsPaths() {
        assertEquals("'a b'", HookInstaller.shellQuote("a b", windows = false))
        assertEquals("'it'\\''s'", HookInstaller.shellQuote("it's", windows = false))
        assertEquals("'C:/Program Files/x.exe'", HookInstaller.shellQuote("C:\\Program Files\\x.exe", windows = true))
        assertEquals("a backslash is part of a Unix file name", "'a\\b'", HookInstaller.shellQuote("a\\b", windows = false))
        assertEquals("'\$HOME `x`'", HookInstaller.shellQuote("\$HOME `x`", windows = false))
    }

    @Test
    fun installWritesAMarkedExecutableScriptAndReplacesOnlyItsOwn() {
        val hooks = File(tmp, "hooks")
        val r1 = HookInstaller.install(hooks, command, windows = true)
        assertTrue(r1 is HookInstaller.Result.Installed && !r1.replaced)
        val hook = File(hooks, "pre-commit")
        val text = hook.readText()
        assertTrue(text.startsWith("#!/bin/sh\n${HookInstaller.MARKER}\n"))
        assertTrue(text, text.contains("'C:/Program Files/Java/bin/java.exe' '-jar' '/opt/it'\\''s here/scanner.jar' '--staged'"))
        assertTrue(text.contains("exit \"\$status\""))
        assertTrue(hook.canExecute())
        val r2 = HookInstaller.install(hooks, command + "--lang" + "es", windows = true)
        assertTrue(r2 is HookInstaller.Result.Installed && r2.replaced)
        assertTrue(hook.readText().contains("'--lang' 'es'"))
    }

    @Test
    fun installNeverOverwritesSomeoneElsesHook() {
        val hooks = File(tmp, "hooks").also { it.mkdirs() }
        val theirs = File(hooks, "pre-commit").also { it.writeText("#!/bin/sh\nnpm test\n") }
        val r = HookInstaller.install(hooks, command)
        assertTrue(r is HookInstaller.Result.Refused)
        assertEquals("#!/bin/sh\nnpm test\n", theirs.readText())
        // The marker must be at the top: a hook that merely mentions it further down is still someone else's.
        theirs.writeText("#!/bin/sh\nnpm test\n\n\n${HookInstaller.MARKER}\n")
        assertTrue(HookInstaller.install(hooks, command) is HookInstaller.Result.Refused)
        theirs.delete()
        File(hooks, "pre-commit").mkdirs()
        assertTrue("a directory named pre-commit", HookInstaller.install(hooks, command) is HookInstaller.Result.Refused)
    }

    @Test
    fun installRefusesAHuskyManagedHooksDirectory() {
        val husky = File(tmp, "proj/.husky/_").also { it.mkdirs() }
        val r = HookInstaller.install(husky, command)
        assertTrue(r is HookInstaller.Result.Refused)
        assertTrue((r as HookInstaller.Result.Refused).reason.contains(".husky/pre-commit"))
        assertFalse(File(husky, "pre-commit").exists())
    }

    @Test
    fun uninstallRemovesOnlyItsOwnHook() {
        val hooks = File(tmp, "hooks")
        assertTrue(HookInstaller.uninstall(hooks) is HookInstaller.Result.NothingToRemove)
        HookInstaller.install(hooks, command)
        assertTrue(HookInstaller.uninstall(hooks) is HookInstaller.Result.Removed)
        assertFalse(File(hooks, "pre-commit").exists())
        val theirs = File(hooks, "pre-commit").also { it.writeText("#!/bin/sh\nmake lint\n") }
        assertTrue(HookInstaller.uninstall(hooks) is HookInstaller.Result.Refused)
        assertTrue(theirs.exists())
    }

    @Test
    fun hooksDirFollowsCoreHooksPath() {
        assertEquals(File(repo, ".git/hooks").canonicalFile, GitIndex.hooksDir(repo).canonicalFile)
        git("config", "core.hooksPath", ".githooks")
        assertEquals(File(repo, ".githooks").canonicalFile, GitIndex.hooksDir(repo).canonicalFile)
    }

    @Test
    fun theCommandLineInstallerChecksItsContextBeforeWritingAnything() {
        // The tests run from class directories: there is no jar or executable for a hook to run.
        val r = cli("--install-hook")
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("not from a jar or a native executable"))
        assertFalse(File(repo, ".git/hooks/pre-commit").exists())
        val outside = cli("--install-hook", dir = File(tmp, "no-hooks"))
        assertEquals(2, outside.exitCode)
        assertTrue(outside.stderr, outside.stderr.contains("needs a Git working tree"))
        for (args in listOf(listOf("--install-hook", "src"), listOf("--install-hook", "--quiet"), listOf("--uninstall-hook", "--lang", "es"),
            listOf("--install-hook", "--uninstall-hook"), listOf("--install-hook", "--staged"))) {
            assertEquals(args.toString(), 2, cli(*args.toTypedArray()).exitCode)
        }
    }

    @Test
    fun theCommandLineUninstallerLeavesAForeignHookAlone() {
        val none = cli("--uninstall-hook")
        assertEquals(0, none.exitCode)
        assertTrue(none.stdout.contains("nothing to remove"))
        val theirs = File(repo, ".git/hooks/pre-commit").also { it.parentFile.mkdirs(); it.writeText("#!/bin/sh\nexit 0\n") }
        val r = cli("--uninstall-hook")
        assertEquals(2, r.exitCode)
        assertTrue(theirs.exists())
    }
}
