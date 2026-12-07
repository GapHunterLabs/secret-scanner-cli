package dev.gaphunter.scannercli

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.file.Files
import java.util.concurrent.TimeUnit

/** `--agent-hook claude-code`: what blocks a Write or Edit, what lets it through, and every way the input can be wrong. */
class AgentHookTest {

    private lateinit var wd: File

    @Before
    fun setUp() {
        wd = Files.createTempDirectory("agent-hook").toFile()
    }

    @After
    fun tearDown() {
        wd.deleteRecursively()
    }

    private fun hook(stdin: String, vararg extra: String, bytes: ByteArray? = null): CliResult {
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        val input = ByteArrayInputStream(bytes ?: stdin.toByteArray(Charsets.UTF_8))
        val code = PrintStream(out, true, "UTF-8").use { o ->
            PrintStream(err, true, "UTF-8").use { e ->
                cliMain(arrayOf("--agent-hook", "claude-code", *extra), o, e, false, wd, input)
            }
        }
        return CliResult(code, out.toString("UTF-8"), err.toString("UTF-8"))
    }

    private fun q(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) when {
            c == '"' -> sb.append("\\\"")
            c == '\\' -> sb.append("\\\\")
            c < ' ' -> sb.append("\\u%04x".format(c.code))
            else -> sb.append(c)
        }
        return sb.append('"').toString()
    }

    private fun call(tool: String, toolInput: String, cwd: File = wd, event: String = "PreToolUse") =
        """{"session_id":"s","transcript_path":"/t.jsonl","cwd":${q(cwd.path)},"permission_mode":"default",""" +
            """"hook_event_name":${q(event)},"tool_name":${q(tool)},"tool_input":$toolInput,"tool_use_id":"toolu_1"}"""

    private fun write(path: File, content: String) = call("Write", """{"file_path":${q(path.path)},"content":${q(content)}}""")

    private fun edit(path: File, old: String, new: String, all: Boolean? = null) =
        call("Edit", """{"file_path":${q(path.path)},"old_string":${q(old)},"new_string":${q(new)}""" +
            (if (all == null) "" else ""","replace_all":$all""") + "}")

    private fun file(rel: String, text: String? = null): File =
        File(wd, rel).apply { parentFile.mkdirs(); if (text != null) writeText(text) }

    private fun assertNoSecret(r: CliResult, vararg secrets: String) {
        for (s in secrets) {
            assertFalse("stdout leaks the secret", r.stdout.contains(s))
            assertFalse("stderr leaks the secret", r.stderr.contains(s))
        }
    }

    // ---- Write ----

    @Test
    fun writeOfANewFileWithAnExactFormatIsBlocked() {
        val r = hook(write(file("src/config.ts"), "export const key = \"${Fake.AWS}\";\n"))
        assertEquals(2, r.exitCode)
        assertEquals("", r.stdout)
        assertTrue(r.stderr, r.stderr.contains("this change to src/config.ts was blocked before it reached the disk"))
        assertTrue(r.stderr, r.stderr.contains("line 1:21  AWS_ACCESS_KEY (high)  AKIA...P8WZ"))
        assertTrue(r.stderr, r.stderr.contains("environment variable"))
        assertTrue(r.stderr, r.stderr.contains("the user puts it there"))
        assertTrue(r.stderr, r.stderr.contains("--explain AWS_ACCESS_KEY"))
        assertNoSecret(r, Fake.AWS)
    }

    @Test
    fun cleanWriteGoesAheadSilently() {
        val r = hook(write(file("src/config.ts"), "export const key = process.env.AWS_ACCESS_KEY_ID;\n"))
        assertEquals(0, r.exitCode)
        assertEquals("", r.stdout)
        assertEquals("", r.stderr)
    }

    @Test
    fun emptyContentGoesAhead() {
        assertEquals(0, hook(write(file("empty.env"), "")).exitCode)
    }

    @Test
    fun mediumGuessGoesAheadByDefaultAndBlocksWithFailOnAll() {
        val f = file("app.env")
        assertEquals(0, hook(write(f, "API_TOKEN=${Fake.GENERIC}\n")).exitCode)
        val r = hook(write(f, "API_TOKEN=${Fake.GENERIC}\n"), "--fail-on", "all")
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("GENERIC_HIGH_ENTROPY (medium)"))
        assertNoSecret(r, Fake.GENERIC)
        assertEquals(2, hook(write(f, "API_TOKEN=${Fake.GENERIC}\n"), "--fail-on", "medium").exitCode)
        assertEquals(0, hook(write(f, "API_TOKEN=${Fake.GENERIC}\n"), "--fail-on", "high").exitCode)
    }

    @Test
    fun noFailAndFailOnNoneNeverBlock() {
        val f = file("a.env")
        assertEquals(0, hook(write(f, "K=${Fake.AWS}\n"), "--no-fail").exitCode)
        assertEquals(0, hook(write(f, "K=${Fake.AWS}\n"), "--fail-on", "none").exitCode)
    }

    @Test
    fun rewritingAFileThatAlreadyHoldsTheSecretIsNotBlockedForIt() {
        val f = file("legacy.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\nDEBUG=false\n")
        assertEquals(0, hook(write(f, "AWS_ACCESS_KEY_ID=${Fake.AWS}\nDEBUG=true\n")).exitCode)
        // A second, different secret in the same rewrite is new: only that one is reported.
        val r = hook(write(f, "AWS_ACCESS_KEY_ID=${Fake.AWS}\nGH=${Fake.GITHUB}\n"))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("GITHUB_TOKEN"))
        assertFalse(r.stderr, r.stderr.contains("AWS_ACCESS_KEY ("))
        assertTrue(r.stderr, r.stderr.contains("It adds 1 secret:"))
    }

    @Test
    fun aSecretCopiedToAnotherFileIsNewThere() {
        file("ignored.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        val r = hook(write(file("src/settings.py"), "AWS_KEY = \"${Fake.AWS}\"\n"))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("src/settings.py"))
    }

    @Test
    fun aNulCharacterDoesNotHideTheSecret() {
        // A file scan skips content with NUL bytes as binary; text an agent writes is checked whatever it holds.
        val r = hook(write(file("a.env"), "\u0000\u0000\nAWS_ACCESS_KEY_ID=${Fake.AWS}\n"))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("line 2:"))
    }

    @Test
    fun aKeyEscapedInTheJsonIsDecodedAndBlocked() {
        val escaped = Fake.AWS.map { "\\u%04x".format(it.code) }.joinToString("")
        val json = call("Write", """{"file_path":${q(file("a.env").path)},"content":"KEY=$escaped\n"}""")
        assertFalse(json.contains(Fake.AWS))
        assertEquals(2, hook(json).exitCode)
    }

    @Test
    fun aByteOrderMarkInFrontOfTheInputIsAccepted() {
        val json = write(file("a.env"), "K=${Fake.AWS}\n")
        val bytes = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) + json.toByteArray(Charsets.UTF_8)
        assertEquals(2, hook("", bytes = bytes).exitCode)
    }

    @Test
    fun templateFilesStillBlockExactFormatsButNotGuesses() {
        val f = file(".env.example")
        assertEquals(2, hook(write(f, "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")).exitCode)
        assertEquals(0, hook(write(f, "API_TOKEN=${Fake.GENERIC}\n"), "--fail-on", "all").exitCode)
    }

    @Test
    fun testPathsAreTaggedAndStillBlocked() {
        val r = hook(write(file("tests/fixtures/creds.env"), "K=${Fake.AWS}\n"))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("[test-or-example]"))
    }

    @Test
    fun everyExactFormatIsBlockedAndNeverPrinted() {
        for ((kind, pair) in Fake.BY_KIND) {
            if (kind == "GENERIC_HIGH_ENTROPY") continue
            val (line, secret) = pair
            val r = hook(write(file("src/x.yml"), line + "\n"))
            assertEquals(kind, 2, r.exitCode)
            assertTrue("$kind: ${r.stderr}", r.stderr.contains(kind))
            assertNoSecret(r, secret)
        }
    }

    // ---- Edit and MultiEdit ----

    @Test
    fun editThatAddsAKeyIsBlockedAtItsLineInTheResultingFile() {
        val f = file("src/app.py", "import os\n\nREGION = \"eu-west-1\"\nKEY = os.environ[\"KEY\"]\n")
        val r = hook(edit(f, "KEY = os.environ[\"KEY\"]", "KEY = \"${Fake.AWS}\""))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("line 4:8"))
        assertFalse(r.stderr, r.stderr.contains("does not apply"))
        assertNoSecret(r, Fake.AWS)
    }

    @Test
    fun editNextToAnExistingSecretGoesAhead() {
        val f = file("legacy.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\nDEBUG=false\n")
        assertEquals(0, hook(edit(f, "DEBUG=false", "DEBUG=true")).exitCode)
        // Even when the edit's own text repeats the line that holds the old secret.
        assertEquals(0, hook(edit(f, "AWS_ACCESS_KEY_ID=${Fake.AWS}\nDEBUG=false", "AWS_ACCESS_KEY_ID=${Fake.AWS}\nDEBUG=true")).exitCode)
    }

    @Test
    fun aKeyWrittenInTwoEditsIsBlockedOnTheSecond() {
        val half = Fake.AWS.substring(0, 10)
        val f = file("a.env")
        assertEquals(0, hook(write(f, "AWS_ACCESS_KEY_ID=$half\n")).exitCode)
        f.writeText("AWS_ACCESS_KEY_ID=$half\n")
        val r = hook(edit(f, "=$half", "=${Fake.AWS}"))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("AWS_ACCESS_KEY"))
        // Appending the rest is caught the same way.
        assertEquals(2, hook(edit(f, half, half + Fake.AWS.substring(10))).exitCode)
    }

    @Test
    fun replaceAllAndReplaceFirstBothBuildTheResultingFile() {
        val f = file("a.env", "A=REPLACE_ME\nB=REPLACE_ME\n")
        val first = hook(edit(f, "REPLACE_ME", Fake.AWS, all = false))
        assertEquals(2, first.exitCode)
        assertTrue(first.stderr, first.stderr.contains("line 1:"))
        assertFalse(first.stderr, first.stderr.contains("line 2:"))
        val all = hook(edit(f, "REPLACE_ME", Fake.AWS, all = true))
        assertEquals(2, all.exitCode)
        // The same value twice is one value: reported at each place it appears.
        assertTrue(all.stderr, all.stderr.contains("line 1:") && all.stderr.contains("line 2:"))
        assertTrue(all.stderr, all.stderr.contains("It adds 1 secret:"))
    }

    @Test
    fun editThatDoesNotApplyChecksTheTextItAdds() {
        val f = file("a.env", "DEBUG=false\n")
        val r = hook(edit(f, "NOT THERE", "X=1\nAWS_ACCESS_KEY_ID=${Fake.AWS}"))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("does not apply to the file as it is now"))
        assertTrue(r.stderr, r.stderr.contains("line 2:"))
        assertEquals(0, hook(edit(f, "NOT THERE", "DEBUG=true")).exitCode)
    }

    @Test
    fun editOfAMissingFileChecksTheNewText() {
        val f = File(wd, "new/creds.env")
        assertEquals(2, hook(edit(f, "", "AWS_ACCESS_KEY_ID=${Fake.AWS}")).exitCode)
        assertEquals(2, hook(edit(f, "x", "AWS_ACCESS_KEY_ID=${Fake.AWS}")).exitCode)
        assertEquals(0, hook(edit(f, "", "AWS_ACCESS_KEY_ID=")).exitCode)
    }

    @Test
    fun editWithLfTextAppliesToACrlfFile() {
        val f = file("a.env", "A=1\r\nB=REPLACE_ME\r\nC=3\r\n")
        val r = hook(edit(f, "B=REPLACE_ME\nC=3", "B=${Fake.AWS}\nC=3"))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("line 2:3"))
        assertFalse(r.stderr, r.stderr.contains("does not apply"))
    }

    @Test
    fun multiEditAppliesEveryEditInOrder() {
        val f = file("a.env", "A=1\nB=2\n")
        val edits = """[{"old_string":"A=1","new_string":"A=one"},{"old_string":"B=2","new_string":"B=${Fake.AWS}","replace_all":false}]"""
        val r = hook(call("MultiEdit", """{"file_path":${q(f.path)},"edits":$edits}"""))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("line 2:3"))
        val clean = """[{"old_string":"A=1","new_string":"A=one"}]"""
        assertEquals(0, hook(call("MultiEdit", """{"file_path":${q(f.path)},"edits":$clean}""")).exitCode)
    }

    // ---- tools this hook does not check ----

    @Test
    fun otherToolsGoAheadUnchecked() {
        assertEquals(0, hook(call("Bash", """{"command":"echo ${Fake.AWS} > .env"}""")).exitCode)
        assertEquals(0, hook(call("Read", """{"file_path":${q(File(wd, "a").path)}}""")).exitCode)
        assertEquals(0, hook(call("Bash", "null")).exitCode)
    }

    // ---- configuration ----

    @Test
    fun scannerIgnoreAndConfigAreReadFromTheSessionCwd() {
        val project = File(wd, "project").apply { mkdirs() }
        File(project, ".scannerignore").writeText("fixtures/\n")
        val inside = File(project, "fixtures/creds.env")
        assertEquals(0, hook(call("Write", """{"file_path":${q(inside.path)},"content":${q("K=${Fake.AWS}\n")}}""", cwd = project)).exitCode)
        // Without that cwd, wd has no .scannerignore: blocked.
        assertEquals(2, hook(call("Write", """{"file_path":${q(inside.path)},"content":${q("K=${Fake.AWS}\n")}}""")).exitCode)
        File(project, ".secret-scanner.json").writeText("""{"disableRules":["AWS_ACCESS_KEY"]}""")
        val other = File(project, "src/a.env")
        assertEquals(0, hook(call("Write", """{"file_path":${q(other.path)},"content":${q("K=${Fake.AWS}\n")}}""", cwd = project)).exitCode)
        assertEquals(2, hook(call("Write", """{"file_path":${q(other.path)},"content":${q("K=${Fake.AWS}\n")}}""", cwd = project), "--no-config").exitCode)
    }

    @Test
    fun exclusionsNeverApplyToAFileOutsideTheProject() {
        val project = File(wd, "project").apply { mkdirs() }
        File(project, ".scannerignore").writeText("*\n")
        val outside = File(wd, "elsewhere/creds.env")
        val r = hook(call("Write", """{"file_path":${q(outside.path)},"content":${q("K=${Fake.AWS}\n")}}""", cwd = project))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains(outside.absoluteFile.normalize().path.replace(File.separatorChar, '/')))
    }

    @Test
    fun excludeFlagAndConfigFailOnApply() {
        val f = file("gen/a.env")
        assertEquals(0, hook(write(f, "K=${Fake.AWS}\n"), "--exclude", "gen/").exitCode)
        File(wd, ".secret-scanner.json").writeText("""{"failOn":"all"}""")
        assertEquals(2, hook(write(file("b.env"), "API_TOKEN=${Fake.GENERIC}\n")).exitCode)
        assertEquals(0, hook(write(file("b.env"), "API_TOKEN=${Fake.GENERIC}\n"), "--fail-on", "high").exitCode)
    }

    @Test
    fun anInvalidConfigurationBlocks() {
        File(wd, ".secret-scanner.json").writeText("{ not json")
        val r = hook(write(file("a.txt"), "hello\n"))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains(".secret-scanner.json"))
    }

    @Test
    fun maxFindingsShortensTheListButNotTheVerdict() {
        val r = hook(write(file("a.env"), "A=${Fake.AWS}\nB=${Fake.GITHUB}\nC=${Fake.STRIPE}\n"), "--max-findings", "1")
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("It adds 3 secrets:"))
        assertTrue(r.stderr, r.stderr.contains("and 2 more"))
    }

    @Test
    fun spanishMessage() {
        val r = hook(write(file("a.env"), "K=${Fake.AWS}\n"), "--lang", "es")
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("se bloqueó este cambio en a.env antes de llegar al disco"))
        assertTrue(r.stderr, r.stderr.contains("línea 1:3"))
        assertTrue(r.stderr, r.stderr.contains("--lang es"))
        assertNoSecret(r, Fake.AWS)
    }

    // ---- size: over the limit blocks, so padding is no way around the check ----

    @Test
    fun contentOverTheSizeLimitIsBlockedNotSkipped() {
        val padded = "K=${Fake.AWS}\n" + "x".repeat(1024 * 1024)
        val r = hook(write(file("a.env"), padded), "--max-file-size", "1")
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("over the 1 MB limit, so it was not checked; blocked"))
        // Clean content over the limit is blocked too: it was not checked.
        assertEquals(2, hook(write(file("b.txt"), "x".repeat(1024 * 1024 + 1)), "--max-file-size", "1").exitCode)
        // Exactly at the limit is checked.
        assertEquals(0, hook(write(file("c.txt"), "x".repeat(1024 * 1024)), "--max-file-size", "1").exitCode)
        // 0 means no limit.
        assertEquals(2, hook(write(file("a.env"), padded), "--max-file-size", "0").exitCode)
    }

    // ---- input that cannot be read blocks the call ----

    private fun assertBlockedInput(stdin: String, expected: String) {
        val r = hook(stdin)
        assertEquals(stdin, 2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains(expected))
        assertTrue(r.stderr, r.stderr.trimEnd().endsWith("blocked"))
        assertEquals("", r.stdout)
    }

    @Test
    fun malformedInputBlocks() {
        val f = file("a.env").path
        assertBlockedInput("", "not valid JSON")
        assertBlockedInput("   ", "not valid JSON")
        assertBlockedInput("{", "not valid JSON")
        assertBlockedInput("[]", "must be a JSON object")
        assertBlockedInput("null", "must be a JSON object")
        assertBlockedInput("""{"tool_name":"Write"}""", "hook_event_name is missing")
        assertBlockedInput(call("Write", "{}", event = "PostToolUse"), "hook_event_name is 'PostToolUse'")
        assertBlockedInput("""{"hook_event_name":"PreToolUse"}""", "tool_name is missing")
        assertBlockedInput("""{"hook_event_name":"PreToolUse","tool_name":7}""", "tool_name is missing or not a string")
        assertBlockedInput(call("Write", "null"), "Write: tool_input is missing")
        assertBlockedInput(call("Write", "[]"), "Write: tool_input is missing")
        assertBlockedInput(call("Write", """{"content":"x"}"""), "tool_input.file_path is missing")
        assertBlockedInput(call("Write", """{"file_path":"","content":"x"}"""), "tool_input.file_path is empty")
        assertBlockedInput(call("Write", """{"file_path":"   ","content":"x"}"""), "tool_input.file_path is empty")
        assertBlockedInput(call("Write", """{"file_path":${q(f)}}"""), "tool_input.content is missing")
        assertBlockedInput(call("Write", """{"file_path":${q(f)},"content":42}"""), "tool_input.content is missing or not a string")
        assertBlockedInput(call("Edit", """{"file_path":${q(f)},"old_string":"a"}"""), "tool_input.new_string is missing")
        assertBlockedInput(call("Edit", """{"file_path":${q(f)},"old_string":"a","new_string":"b","replace_all":"yes"}"""), "replace_all must be true or false")
        assertBlockedInput(call("MultiEdit", """{"file_path":${q(f)}}"""), "tool_input.edits is missing")
        assertBlockedInput(call("MultiEdit", """{"file_path":${q(f)},"edits":[]}"""), "tool_input.edits is empty")
        assertBlockedInput(call("MultiEdit", """{"file_path":${q(f)},"edits":[1]}"""), "tool_input.edits[0] is not an object")
        assertBlockedInput(call("MultiEdit", """{"file_path":${q(f)},"edits":[{"old_string":"a"}]}"""), "tool_input.edits[0].new_string is missing")
    }

    @Test
    fun anErrorNeverRepeatsTheContent() {
        // Broken JSON around a secret: the message gives an offset, never the text.
        val r = hook("""{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"content":"${Fake.AWS}" """)
        assertEquals(2, r.exitCode)
        assertNoSecret(r, Fake.AWS)
    }

    // ---- arguments ----

    private fun args(vararg a: String): CliResult {
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        val code = PrintStream(out, true, "UTF-8").use { o ->
            PrintStream(err, true, "UTF-8").use { e -> cliMain(arrayOf(*a), o, e, false, wd, ByteArrayInputStream(ByteArray(0))) }
        }
        return CliResult(code, out.toString("UTF-8"), err.toString("UTF-8"))
    }

    @Test
    fun argumentsAreCheckedBeforeReadingStdin() {
        assertTrue(args("--agent-hook", "codex").stderr.contains("unknown --agent-hook 'codex' (expected claude-code)"))
        assertTrue(args("--agent-hook").stderr.contains("--agent-hook needs a value"))
        assertTrue(args("--agent-hook", "claude-code", "src").stderr.contains("takes no path"))
        for (extra in listOf(listOf("--format", "json"), listOf("--out", "x.json"), listOf("--staged"), listOf("--reveal", "4"),
            listOf("--dry-run"), listOf("--quiet"), listOf("--verbose"), listOf("--follow-external-links"), listOf("--banner"))) {
            val r = args("--agent-hook", "claude-code", *extra.toTypedArray())
            assertEquals(extra.toString(), 2, r.exitCode)
            assertTrue(r.stderr, r.stderr.contains("--agent-hook takes only"))
        }
        assertEquals(2, args("--agent-hook", "claude-code", "--agent-hook", "claude-code").exitCode)
        assertTrue(args("--agent-hook", "claude-code", "--lang", "fr").stderr.contains("unknown --lang"))
        assertTrue(args("--agent-hook", "claude-code", "--fail-on", "low").stderr.contains("unknown --fail-on"))
        assertTrue(args("--lang", "es", ".").stderr.contains("--agent-hook"))
        assertTrue(args("--explain", "AWS_ACCESS_KEY", "--agent-hook", "claude-code").stderr.contains("--explain takes no other option"))
        assertTrue(args("--help").stdout.contains("--agent-hook claude-code"))
    }

    @Test
    fun expectSha256IsCheckedBeforeTheInput() {
        // Tests run from classes, so there is no artifact to check: refused (exit 2) whatever stdin holds.
        val r = hook(write(file("a.txt"), "hello\n"), "--expect-sha256", "0".repeat(64))
        assertEquals(2, r.exitCode)
        assertTrue(r.stderr, r.stderr.contains("--expect-sha256"))
    }

    // ---- the real process: exit code, stdin and stderr as Claude Code sees them ----

    @Test
    fun realProcessReadsStdinAndExitsTwo() {
        val json = write(file("src/tú.env"), "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        val r = runWithStdin(json, "--agent-hook", "claude-code", "--lang", "es")
        assertEquals(2, r.exitCode)
        assertEquals("", r.stdout)
        assertTrue(r.stderr, r.stderr.contains("src/tú.env"))
        assertTrue(r.stderr, r.stderr.contains("línea 1:19"))
        assertNoSecret(r, Fake.AWS)
        val clean = runWithStdin(write(file("src/ok.env"), "A=1\n"), "--agent-hook", "claude-code")
        assertEquals(0, clean.exitCode)
        assertEquals("", clean.stdout + clean.stderr)
    }

    private fun runWithStdin(stdin: String, vararg args: String): CliResult {
        val java = File(System.getProperty("java.home"), "bin/java").path
        val cmd = listOf(java, "-Xmx256m", "-cp", System.getProperty("java.class.path"), "dev.gaphunter.scannercli.MainKt") + args
        val inFile = File.createTempFile("hook-in", ".json").apply { writeText(stdin, Charsets.UTF_8) }
        val outFile = File.createTempFile("hook-out", ".txt")
        val errFile = File.createTempFile("hook-err", ".txt")
        try {
            val p = ProcessBuilder(cmd).directory(wd).redirectInput(inFile).redirectOutput(outFile).redirectError(errFile).start()
            if (!p.waitFor(60, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                error("the hook did not finish in 60 s")
            }
            return CliResult(p.exitValue(), outFile.readText(Charsets.UTF_8), errFile.readText(Charsets.UTF_8))
        } finally {
            inFile.delete(); outFile.delete(); errFile.delete()
        }
    }
}
