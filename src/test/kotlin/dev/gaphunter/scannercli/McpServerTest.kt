package dev.gaphunter.scannercli

import org.junit.After
import org.junit.Assume
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.io.PrintStream
import java.nio.file.Files
import java.util.concurrent.TimeUnit

/** `--mcp`: the protocol in both generations, every malformed message, and what scan_changes reports and never prints. */
@Suppress("UNCHECKED_CAST")
class McpServerTest {

    private lateinit var repo: File

    @Before
    fun setUp() {
        repo = Files.createTempDirectory("mcp-repo").toFile()
        git("init", "-q")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")
        git("config", "core.autocrlf", "false")
        git("config", "commit.gpgsign", "false")
    }

    @After
    fun tearDown() {
        repo.deleteRecursively()
    }

    // ---- helpers ----

    private fun git(vararg args: String, dir: File = repo) {
        val p = ProcessBuilder(listOf("git") + args).directory(dir).redirectErrorStream(true).start()
        val output = String(p.inputStream.readBytes())
        check(p.waitFor(60, TimeUnit.SECONDS) && p.exitValue() == 0) { "git ${args.joinToString(" ")}: $output" }
    }

    private fun commitAll() {
        git("add", "-A")
        git("commit", "-q", "-m", "c")
    }

    private fun file(rel: String, text: String): File = File(repo, rel).apply { parentFile.mkdirs(); writeText(text) }

    private class Session(val code: Int, val raw: String, val stderr: String) {
        val lines: List<String> = if (raw.isEmpty()) emptyList() else raw.split("\n").dropLast(1)
        val messages: List<Map<String, Any?>> = lines.map { StrictJson(it).parse() as Map<String, Any?> }
        fun only(): Map<String, Any?> { assertEquals(raw, 1, messages.size); return messages[0] }
    }

    private fun serve(vararg messages: String, args: Array<String> = emptyArray(), raw: ByteArray? = null, dir: File = repo): Session {
        val input = raw ?: messages.joinToString("") { "$it\n" }.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        val code = PrintStream(out, true, "UTF-8").use { o ->
            PrintStream(err, true, "UTF-8").use { e -> cliMain(arrayOf("--mcp", *args), o, e, false, dir, ByteArrayInputStream(input)) }
        }
        val text = out.toString("UTF-8")
        assertFalse("stdout must not carry a carriage return", text.contains('\r'))
        assertTrue("every message ends with a line feed: $text", text.isEmpty() || text.endsWith("\n"))
        return Session(code, text, err.toString("UTF-8"))
    }

    private val meta = """"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"""

    private fun req(id: Any, method: String, params: String = ""): String {
        val idJson = if (id is String) "\"$id\"" else id.toString()
        return """{"jsonrpc":"2.0","id":$idJson,"method":"$method","params":{$meta${if (params.isEmpty()) "" else ",$params"}}}"""
    }

    private fun call(tool: String, arguments: String = "{}", id: Any = 1) = req(id, "tools/call", """"name":"$tool","arguments":$arguments""")

    private fun init(version: String = "2025-11-25") =
        """{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"$version","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"""

    private fun Map<String, Any?>.obj(key: String) = this[key] as Map<String, Any?>
    private fun Map<String, Any?>.list(key: String) = this[key] as List<Any?>
    private fun Map<String, Any?>.int(key: String) = (this[key] as Number).toInt()
    private fun errorCode(m: Map<String, Any?>) = m.obj("error").int("code")

    /** The structured result of a successful tools/call, after checking that the text block is the same JSON. */
    private fun structured(m: Map<String, Any?>): Map<String, Any?> {
        val result = m.obj("result")
        assertEquals(m.toString(), false, result["isError"])
        val text = (result.list("content")[0] as Map<String, Any?>)["text"] as String
        assertEquals(StrictJson(text).parse(), result["structuredContent"])
        return result.obj("structuredContent")
    }

    private fun toolError(m: Map<String, Any?>): String {
        val result = m.obj("result")
        assertEquals(m.toString(), true, result["isError"])
        return (result.list("content")[0] as Map<String, Any?>)["text"] as String
    }

    private fun scan(vararg args: String, arguments: String = "{}") = structured(serve(call("scan_changes", arguments), args = arrayOf(*args)).only())

    private fun findings(s: Map<String, Any?>) = s.list("findings").map { it as Map<String, Any?> }

    // ---- protocol: the modern generation ----

    @Test
    fun discoverReportsTheModernVersionTheToolsCapabilityAndTheServer() {
        val m = serve(req("d-1", "server/discover")).only()
        assertEquals("2.0", m["jsonrpc"])
        assertEquals("d-1", m["id"])
        val r = m.obj("result")
        assertEquals("complete", r["resultType"])
        assertEquals(listOf("2026-07-28"), r["supportedVersions"])
        assertTrue(r.obj("capabilities").containsKey("tools"))
        assertTrue((r["instructions"] as String).contains("scan_changes"))
        val info = r.obj("_meta").obj("io.modelcontextprotocol/serverInfo")
        assertEquals("secret-scanner-cli", info["name"])
        assertEquals(VERSION, info["version"])
    }

    @Test
    fun integerIdsComeBackAsIntegersAndStringIdsAsStrings() {
        val s = serve(req(7, "ping"), req(-3, "ping"), req("7", "ping"), req(9007199254740991L, "ping"))
        assertEquals(4, s.messages.size)
        assertTrue(s.lines[0], s.lines[0].contains("\"id\":7,"))
        assertTrue(s.lines[1], s.lines[1].contains("\"id\":-3,"))
        assertTrue(s.lines[2], s.lines[2].contains("\"id\":\"7\","))
        assertTrue(s.lines[3], s.lines[3].contains("\"id\":9007199254740991,"))
    }

    @Test
    fun anIdThatIsNotAStringOrAnExactIntegerIsAnInvalidRequest() {
        for (id in listOf("null", "1.5", "true", "{}", "[1]", "9007199254740993", "1e400")) {
            val m = serve("""{"jsonrpc":"2.0","id":$id,"method":"ping"}""").only()
            assertEquals(id, -32600, errorCode(m))
            assertTrue(id, m.containsKey("id") && m["id"] == null)
        }
    }

    @Test
    fun unparsableMessagesGetAParseErrorAndTheServerGoesOn() {
        val bad = "{not json\n".toByteArray() + byteArrayOf(0xC3.toByte(), 0x28, '\n'.code.toByte()) +
            (req(2, "ping") + "\n").toByteArray()
        val s = serve(raw = bad)
        assertEquals(3, s.messages.size)
        assertEquals(-32700, errorCode(s.messages[0]))
        assertEquals(-32700, errorCode(s.messages[1]))
        assertTrue(s.messages[1].obj("error")["message"].toString().contains("UTF-8"))
        assertEquals(2L, (s.messages[2]["id"] as Number).toLong())
        assertEquals(0, s.code)
    }

    @Test
    fun batchesAndNonObjectsAreInvalidRequests() {
        for (msg in listOf("""[${req(1, "ping")}]""", "42", "\"x\"", "null", "true")) {
            val m = serve(msg).only()
            assertEquals(msg, -32600, errorCode(m))
            assertNull(m["id"])
        }
    }

    @Test
    fun aWrongJsonrpcVersionOrMethodIsAnInvalidRequestWithTheId() {
        val cases = listOf(
            """{"id":4,"method":"ping"}""", """{"jsonrpc":"1.0","id":4,"method":"ping"}""",
            """{"jsonrpc":"2.0","id":4}""", """{"jsonrpc":"2.0","id":4,"method":7}""",
        )
        for (msg in cases) {
            val m = serve(msg).only()
            assertEquals(msg, -32600, errorCode(m))
            assertEquals(msg, 4L, (m["id"] as Number).toLong())
        }
    }

    @Test
    fun notificationsAndClientResponsesAreNeverAnswered() {
        val s = serve(
            """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            """{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}""",
            """{"jsonrpc":"2.0","method":"no/such/notification"}""",
            """{"jsonrpc":"2.0","id":5,"result":{}}""",
            """{"jsonrpc":"2.0","id":6,"error":{"code":1,"message":"x"}}""",
            "", "   ", "\r",
        )
        assertEquals(s.raw, 0, s.messages.size)
    }

    @Test
    fun aModernRequestNeedsItsVersionAndCapabilitiesInMeta() {
        val v = "io.modelcontextprotocol/protocolVersion"
        val c = "io.modelcontextprotocol/clientCapabilities"
        val invalid = listOf(
            """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""",
            """{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}""",
            """{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"$v":"2026-07-28"}}}""",
            """{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"$v":"2026-07-28","$c":[]}}}""",
            """{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"$v":20260728,"$c":{}}}}""",
            """{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":"x"}}""",
            """{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[1]}""",
        )
        for (msg in invalid) assertEquals(msg, -32602, errorCode(serve(msg).only()))
    }

    @Test
    fun anUnsupportedVersionListsWhatIsSupported() {
        val v = "io.modelcontextprotocol/protocolVersion"
        val c = "io.modelcontextprotocol/clientCapabilities"
        for (version in listOf("2099-01-01", "2025-11-25", "")) {
            val m = serve("""{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"$v":"$version","$c":{}}}}""").only()
            assertEquals(-32022, errorCode(m))
            val data = m.obj("error").obj("data")
            assertEquals(listOf("2026-07-28"), data["supported"])
            assertEquals(version, data["requested"])
        }
    }

    @Test
    fun unknownMethodsAreNotFound() {
        assertEquals(-32601, errorCode(serve(req(1, "resources/list")).only()))
        assertEquals(-32601, errorCode(serve(req(1, "x".repeat(500))).only()))
        assertTrue(serve(req(1, "x".repeat(500))).raw.length < 400)
    }

    // ---- protocol: the handshake generation ----

    @Test
    fun initializeEchoesASupportedVersionAndOffersItsLatestOtherwise() {
        for ((asked, answered) in listOf("2025-11-25" to "2025-11-25", "2025-06-18" to "2025-06-18",
            "2024-11-05" to "2025-11-25", "2026-07-28" to "2025-11-25", "nonsense" to "2025-11-25")) {
            val r = serve(init(asked)).only().obj("result")
            assertEquals(asked, answered, r["protocolVersion"])
            assertFalse(r.containsKey("resultType"))
            assertTrue(r.obj("capabilities").containsKey("tools"))
            assertEquals("secret-scanner-cli", r.obj("serverInfo")["name"])
            assertTrue((r["instructions"] as String).isNotBlank())
        }
        assertEquals(-32602, errorCode(serve("""{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}""").only()))
        assertEquals(-32602, errorCode(serve("""{"jsonrpc":"2.0","id":0,"method":"initialize"}""").only()))
    }

    @Test
    fun afterInitializeRequestsNeedNoMetaAndResultsHaveNoResultType() {
        val s = serve(init(), """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/list"}""",
            """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"explain_rule","arguments":{"rule":"AWS_ACCESS_KEY"}}}""",
            """{"jsonrpc":"2.0","id":4,"method":"server/discover"}""")
        assertEquals(4, s.messages.size)
        val list = s.messages[1].obj("result")
        assertFalse(list.containsKey("resultType"))
        assertEquals(2, list.list("tools").size)
        assertEquals("AWS_ACCESS_KEY", structured(s.messages[2])["rule"])
        assertEquals(-32601, errorCode(s.messages[3]))
    }

    @Test
    fun pingWorksBeforeInitializeAndInBothGenerations() {
        val s = serve("""{"jsonrpc":"2.0","id":1,"method":"ping"}""", req(2, "ping"))
        assertEquals(emptyMap<String, Any?>(), s.messages[0]["result"])
        assertEquals("complete", s.messages[1].obj("result")["resultType"])
    }

    // ---- message size and framing ----

    @Test
    fun aMessageAtTheLimitIsReadAndOneByteMoreIsRefusedWithoutStopping() {
        val ping = """{"jsonrpc":"2.0","id":1,"method":"ping"}"""
        val atLimit = ping + " ".repeat(McpServer.MAX_MESSAGE_BYTES - ping.length)
        val overLimit = atLimit + " "
        val s = serve(atLimit, overLimit, """{"jsonrpc":"2.0","id":3,"method":"ping"}""")
        assertEquals(3, s.messages.size)
        assertEquals(emptyMap<String, Any?>(), s.messages[0]["result"])
        assertEquals(-32600, errorCode(s.messages[1]))
        assertTrue(s.messages[1].obj("error")["message"].toString().contains("4 MB"))
        assertEquals(3L, (s.messages[2]["id"] as Number).toLong())
    }

    @Test
    fun crlfLinesAndALastMessageWithoutALineFeedAreRead() {
        val s = serve(raw = (req(1, "ping") + "\r\n" + req(2, "ping")).toByteArray())
        assertEquals(2, s.messages.size)
    }

    // ---- tools/list and tools/call errors ----

    @Test
    fun toolsListNamesBothToolsReadOnlyInAFixedOrder() {
        val tools = serve(req(1, "tools/list")).only().obj("result").list("tools").map { it as Map<String, Any?> }
        assertEquals(listOf("scan_changes", "explain_rule"), tools.map { it["name"] })
        for (t in tools) {
            assertEquals(false, t.obj("inputSchema")["additionalProperties"])
            assertEquals(true, t.obj("annotations")["readOnlyHint"])
            assertEquals(false, t.obj("annotations")["openWorldHint"])
        }
        assertTrue(tools[0].containsKey("outputSchema"))
        assertEquals(-32602, errorCode(serve(req(1, "tools/list", """"cursor":"next"""")).only()))
    }

    @Test
    fun malformedCallsAreProtocolErrorsAndBadArgumentsAreToolErrors() {
        assertEquals(-32602, errorCode(serve(call("no_such_tool")).only()))
        assertEquals(-32602, errorCode(serve(req(1, "tools/call", """"arguments":{}""")).only()))
        assertEquals(-32602, errorCode(serve(req(1, "tools/call", """"name":"scan_changes","arguments":[]""")).only()))
        assertEquals(-32602, errorCode(serve(req(1, "tools/call", """"name":7""")).only()))
        val toolErrors = mapOf(
            call("scan_changes", """{"paths":"src"}""") to "only path",
            call("scan_changes", """{"path":7}""") to "path must be a string",
            call("scan_changes", """{"path":"/etc"}""") to "relative",
            call("scan_changes", """{"path":"C:/Windows"}""") to "relative",
            call("scan_changes", """{"path":"C:x"}""") to "relative",
            call("scan_changes", """{"path":"../outside"}""") to "inside the repository",
            call("scan_changes", """{"path":"src/../../outside"}""") to "inside the repository",
            call("explain_rule", "{}") to "rule is required",
            call("explain_rule", """{"rule":7}""") to "rule is required",
            call("explain_rule", """{"rule":"NO_SUCH_RULE"}""") to "unknown rule",
            call("explain_rule", """{"rule":"AWS_ACCESS_KEY","lang":"es"}""") to "only rule",
        )
        for ((msg, expected) in toolErrors) {
            val text = toolError(serve(msg).only())
            assertTrue("$msg -> $text", text.contains(expected))
        }
    }

    @Test
    fun theScopeOfAPathStaysInsideTheRepository() {
        assertNull(McpServer.scopeOf(""))
        assertNull(McpServer.scopeOf("."))
        assertNull(McpServer.scopeOf("src/.."))
        assertEquals("src", McpServer.scopeOf("./src/"))
        assertEquals("src/app.py", McpServer.scopeOf("src\\app.py"))
        assertEquals("a/c", McpServer.scopeOf("a/b/../c"))
    }

    /** A folder link at [link] to [target]: a junction on Windows (no admin rights needed), a symlink elsewhere. */
    private fun folderLink(link: File, target: File) {
        val made = try {
            if (System.getProperty("os.name").startsWith("Windows")) {
                val p = ProcessBuilder("cmd", "/c", "mklink", "/J", link.path, target.path).redirectErrorStream(true).start()
                p.inputStream.readBytes()
                p.waitFor(30, TimeUnit.SECONDS) && p.exitValue() == 0
            } else {
                Files.createSymbolicLink(link.toPath(), target.toPath()); true
            }
        } catch (e: Exception) {
            false
        }
        Assume.assumeTrue("cannot create a folder link here", made && link.exists())
    }

    @Test
    fun aFileReachedThroughAFolderLinkIsNotInsideTheRepository() {
        val outside = Files.createTempDirectory("mcp-outside").toFile()
        try {
            File(outside, "keys.env").writeText("AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
            folderLink(File(repo, "lnk"), outside)
            val top = repo.toPath().toRealPath()
            assertFalse(McpServer.insideRepo(top, File(repo, "lnk/keys.env")))
            assertFalse(McpServer.insideRepo(top, File(repo, "missing.env")))
            assertTrue(McpServer.insideRepo(top, file("src/in.env", "A=1\n")))
        } finally {
            File(repo, "lnk").delete()
            outside.deleteRecursively()
        }
    }

    @Test
    fun scanChangesNeverReadsThroughAFolderLink() {
        val outside = Files.createTempDirectory("mcp-outside").toFile()
        try {
            File(outside, "keys.env").writeText("AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
            file("README.md", "hi\n")
            commitAll()
            folderLink(File(repo, "lnk"), outside)
            val session = serve(call("scan_changes"))
            assertFalse(session.raw.contains(Fake.AWS))
            val s = structured(session.only())
            assertEquals(emptyList<Any?>(), s.list("findings"))
        } finally {
            File(repo, "lnk").delete()
            outside.deleteRecursively()
        }
    }

    // ---- start-up ----

    @Test
    fun outsideAGitRepositoryTheServerDoesNotStart() {
        val plain = Files.createTempDirectory("mcp-plain").toFile()
        try {
            val s = serve(req(1, "ping"), dir = plain)
            assertEquals(2, s.code)
            assertEquals("", s.raw)
            assertTrue(s.stderr, s.stderr.contains("--mcp needs a Git working tree"))
        } finally {
            plain.deleteRecursively()
        }
    }

    @Test
    fun anInvalidConfigurationStopsTheServerBeforeItAnswers() {
        file(".secret-scanner.json", """{"failOn": "sometimes"}""")
        val s = serve(req(1, "ping"))
        assertEquals(2, s.code)
        assertEquals("", s.raw)
        assertTrue(s.stderr, s.stderr.isNotBlank())
    }

    @Test
    fun optionsThatDoNotChangeAScanAreRefused() {
        for (extra in listOf(arrayOf("--format", "json"), arrayOf("--staged"), arrayOf("--reveal", "4"), arrayOf("--dry-run"),
            arrayOf("--agent-hook", "claude-code"), arrayOf(repo.path, repo.path))) {
            val s = serve(req(1, "ping"), args = extra)
            assertEquals(extra.joinToString(), 2, s.code)
            assertEquals("", s.raw)
        }
        val missing = serve(req(1, "ping"), args = arrayOf(File(repo, "nope").path))
        assertEquals(2, missing.code)
        assertTrue(missing.stderr, missing.stderr.contains("needs a folder"))
    }

    @Test
    fun aSubfolderServesTheWholeRepository() {
        file("src/app.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        val sub = File(repo, "docs").apply { mkdirs() }
        val s = structured(serve(call("scan_changes"), args = arrayOf(sub.path)).only())
        assertEquals(listOf("src/app.env"), findings(s).map { it["file"] })
    }

    // ---- scan_changes ----

    @Test
    fun anUntrackedFileWithAKeyIsReportedMaskedWithItsFix() {
        file("README.md", "hi\n")
        commitAll()
        file("src/app.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        val session = serve(call("scan_changes"))
        assertFalse("the full key is never printed", session.raw.contains(Fake.AWS))
        val s = structured(session.only())
        val f = findings(s).single()
        assertEquals("src/app.env", f["file"])
        assertEquals(1, f.int("line"))
        assertEquals(19, f.int("column"))
        assertEquals("AWS_ACCESS_KEY", f["rule"])
        assertEquals("high", f["severity"])
        assertEquals("AKIA...P8WZ", f["masked"])
        assertEquals(true, f["blocking"])
        val summary = s.obj("summary")
        assertEquals(1, summary.int("newFindings"))
        assertEquals(1, summary.int("blocking"))
        assertEquals("high", summary["failOn"])
        assertEquals(1, summary.int("scannedFiles"))
        val rule = s.obj("rules").obj("AWS_ACCESS_KEY")
        assertTrue((rule["steps"] as List<*>).isNotEmpty())
        assertTrue((rule["docsUrl"] as String).startsWith("https://"))
        assertEquals(4, s.list("howToFix").size)
    }

    @Test
    fun aKeyAlreadyCommittedIsCountedButNotListed() {
        file("src/app.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        commitAll()
        file("src/app.env", "# region\nAWS_ACCESS_KEY_ID=${Fake.AWS}\nREGION=eu-west-1\n")
        val s = scan()
        assertEquals(emptyList<Any?>(), s.list("findings"))
        assertEquals(1, s.obj("summary").int("alreadyCommitted"))
        assertEquals(emptyList<Any?>(), s.list("howToFix"))
        assertTrue(s.obj("summary")["message"].toString().startsWith("No new secrets"))
    }

    @Test
    fun aNewKeyNextToACommittedOneIsListedAlone() {
        file("src/app.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        commitAll()
        file("src/app.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\nGITHUB_TOKEN=${Fake.GITHUB}\n")
        val s = scan()
        assertEquals(listOf("GITHUB_TOKEN"), findings(s).map { it["rule"] })
        assertEquals(1, s.obj("summary").int("alreadyCommitted"))
    }

    @Test
    fun theWorkingTreeIsScannedNotTheIndexAndDeletionsAreLeftOut() {
        file("a.env", "A=1\n")
        file("gone.env", "B=2\n")
        commitAll()
        file("a.env", "A=1\nTOKEN=${Fake.GITHUB}\n")
        File(repo, "gone.env").delete()
        git("add", "-A")
        file("a.env", "A=1\nAWS_ACCESS_KEY_ID=${Fake.AWS}\n")  // the staged version has the GitHub token, the file the AWS key
        val s = scan()
        assertEquals(listOf("AWS_ACCESS_KEY"), findings(s).map { it["rule"] })
        assertEquals(1, s.obj("summary").int("scannedFiles"))
    }

    @Test
    fun ignoredFilesAreNotScannedAndScannerignoreExcludes() {
        file(".gitignore", ".env\n")
        commitAll()
        file(".env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        file("fixtures/keys.yml", "key: ${Fake.AWS}\n")
        file(".scannerignore", "fixtures/\n")
        val s = scan()
        assertEquals(emptyList<Any?>(), s.list("findings"))
        assertEquals(1, s.obj("summary").int("excludedFiles"))
    }

    @Test
    fun aPathNarrowsTheScanWithoutMatchingAPrefixOfAName() {
        file("src/app.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        file("srcx/other.env", "TOKEN=${Fake.GITHUB}\n")
        file("docs/notes.env", "SLACK=${Fake.SLACK}\n")
        fun files(path: String) = findings(scan(arguments = """{"path":"$path"}""")).map { it["file"] }
        assertEquals(listOf("src/app.env"), files("src"))
        assertEquals(listOf("src/app.env"), files("./src/"))
        assertEquals(listOf("src/app.env"), files("src/app.env"))
        assertEquals(listOf("srcx/other.env"), files("srcx"))
        assertEquals(emptyList<Any?>(), files("sr"))
        assertEquals(3, files(".").size)
    }

    @Test
    fun beforeTheFirstCommitEveryFileIsNew() {
        file("staged.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        git("add", "staged.env")
        file("untracked.env", "TOKEN=${Fake.GITHUB}\n")
        val s = scan()
        assertEquals(listOf("staged.env", "untracked.env"), findings(s).map { it["file"] })
    }

    @Test
    fun aNewFileStagedInARepositoryWithHistoryIsReported() {
        file("README.md", "hi\n")
        commitAll()
        file("src/new.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        git("add", "src/new.env")
        val s = scan()
        assertEquals(listOf("src/new.env"), findings(s).map { it["file"] })
        assertEquals(0, s.obj("summary").int("alreadyCommitted"))
    }

    @Test
    fun aNestedRepositoryIsListedAsSkippedNotRead() {
        file("README.md", "hi\n")
        commitAll()
        val sub = File(repo, "sub").apply { mkdirs() }
        git("init", "-q", dir = sub)
        File(sub, "keys.env").writeText("AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        val s = scan()
        assertEquals(emptyList<Any?>(), s.list("findings"))
        val skipped = s.list("skipped").map { it as Map<String, Any?> }.associate { it["file"] to it["reason"] }
        assertEquals(mapOf("sub/" to "not a regular file"), skipped)
    }

    @Test
    fun theLevelComesFromTheConfigurationAndMediumBlocksOnlyMedium() {
        file("config.yml", "${Fake.BY_KIND.getValue("GENERIC_HIGH_ENTROPY").first}\nkey: ${Fake.AWS}\n")
        val medium = scan("--fail-on", "medium")
        assertEquals("medium", medium.obj("summary")["failOn"])
        assertEquals(mapOf("GENERIC_HIGH_ENTROPY" to true, "AWS_ACCESS_KEY" to true),
            findings(medium).associate { it["rule"] to it["blocking"] })
        file(".secret-scanner.json", """{"failOn": "all"}""")
        val fromConfig = scan()
        assertEquals("all", fromConfig.obj("summary")["failOn"])
        assertEquals(2, fromConfig.obj("summary").int("blocking"))
        assertEquals("high", scan("--fail-on", "high").obj("summary")["failOn"])
    }

    @Test
    fun anOversizedFileIsNeverReadIntoMemory() {
        // 400 MB of sparse file against a 256 MB heap: reading it before the size check would end the process.
        file("README.md", "hi\n")
        commitAll()
        java.io.RandomAccessFile(File(repo, "huge.env"), "rw").use { it.setLength(400L * 1024 * 1024) }
        val java = File(System.getProperty("java.home"), "bin/java").path
        val cmd = listOf(java, "-Xmx256m", "-cp", System.getProperty("java.class.path"), "dev.gaphunter.scannercli.MainKt", "--mcp")
        val inFile = File.createTempFile("mcp-in", ".jsonl").apply { writeText(call("scan_changes") + "\n") }
        val outFile = File.createTempFile("mcp-out", ".jsonl")
        val errFile = File.createTempFile("mcp-err", ".txt")
        try {
            val p = ProcessBuilder(cmd).directory(repo).redirectInput(inFile).redirectOutput(outFile).redirectError(errFile).start()
            check(p.waitFor(120, TimeUnit.SECONDS)) { "the server did not exit" }
            assertEquals(errFile.readText(), 0, p.exitValue())
            val s = structured(StrictJson(outFile.readText().trim()).parse() as Map<String, Any?>)
            val skipped = s.list("skipped").map { it as Map<String, Any?> }.associate { it["file"] to it["reason"] }
            assertEquals(mapOf("huge.env" to "too large"), skipped)
        } finally {
            inFile.delete(); outFile.delete(); errFile.delete()
        }
    }

    @Test
    fun binaryAndOversizedFilesAreSkippedAndListed() {
        File(repo, "blob.bin").writeBytes(byteArrayOf(0, 1, 2, 0) + "AWS_ACCESS_KEY_ID=${Fake.AWS}\n".toByteArray() + ByteArray(64))
        file("big.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n" + "x".repeat(1024 * 1024))
        val s = scan("--max-file-size", "1")
        assertEquals(emptyList<Any?>(), s.list("findings"))
        val skipped = s.list("skipped").map { it as Map<String, Any?> }.associate { it["file"] to it["reason"] }
        assertEquals(mapOf("blob.bin" to "binary", "big.env" to "too large"), skipped)
        assertEquals(2, s.obj("summary").int("skippedFiles"))
    }

    @Test
    fun aGuessIsListedButBlocksOnlyAtTheLevelAsked() {
        file("config.yml", "${Fake.BY_KIND.getValue("GENERIC_HIGH_ENTROPY").first}\nkey: ${Fake.AWS}\n")
        val byDefault = findings(scan()).associate { it["rule"] to it["blocking"] }
        assertEquals(mapOf("GENERIC_HIGH_ENTROPY" to false, "AWS_ACCESS_KEY" to true), byDefault)
        val all = findings(scan("--fail-on", "all")).associate { it["rule"] to it["blocking"] }
        assertEquals(mapOf("GENERIC_HIGH_ENTROPY" to true, "AWS_ACCESS_KEY" to true), all)
        val none = scan("--no-fail")
        assertEquals("none", none.obj("summary")["failOn"])
        assertEquals(0, none.obj("summary").int("blocking"))
        assertTrue(findings(none).none { it["blocking"] == true })
    }

    @Test
    fun maxFindingsListsTheFirstOnesAndCountsAll() {
        file("a.env", "A=${Fake.AWS}\nB=${Fake.GITHUB}\nC=${Fake.STRIPE}\n")
        val s = scan("--max-findings", "2")
        assertEquals(2, s.list("findings").size)
        assertEquals(3, s.obj("summary").int("newFindings"))
        assertEquals(2, s.obj("summary").int("listed"))
        assertTrue(s.obj("summary")["message"].toString().contains("first 2"))
    }

    @Test
    fun everyFormatIsReportedAndNoneIsEverPrintedWhole() {
        for ((kind, pair) in Fake.BY_KIND) file("formats/${kind.lowercase()}.yml", pair.first + "\n")
        val session = serve(call("scan_changes"), args = arrayOf("--max-findings", "100"))
        for ((kind, pair) in Fake.BY_KIND) {
            assertFalse("$kind leaks", session.raw.contains(pair.second))
        }
        val rules = findings(structured(session.only())).map { it["rule"] }.toSet()
        for (kind in Fake.BY_KIND.keys) assertTrue("$kind missing from $rules", kind in rules)
    }

    @Test
    fun spanishAppliesToTheMessageTheFixAndTheRules() {
        file("a.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        val s = scan("--lang", "es")
        assertTrue(s.obj("summary")["message"].toString().contains("secreto(s) nuevo(s)"))
        assertTrue(s.list("howToFix").joinToString().contains("variable de entorno"))
        val e = structured(serve(call("explain_rule", """{"rule":"aws_access_key"}"""), args = arrayOf("--lang", "es")).only())
        assertEquals("AWS_ACCESS_KEY", e["rule"])
        assertTrue((e["steps"] as List<*>).isNotEmpty())
    }

    @Test
    fun aFileNameWithAccentsAndSpacesComesBackExactly() {
        file("src/tú mismo.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        assertEquals(listOf("src/tú mismo.env"), findings(scan()).map { it["file"] })
    }

    // ---- a live session: the configuration is read again for each scan ----

    @Test
    fun aConfigurationChangeAppliesToTheNextScanAndABrokenOneIsAToolError() {
        file("a.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        val toServer = PipedOutputStream()
        val input = PipedInputStream(toServer, 1 shl 16)
        val out = ByteArrayOutputStream()
        var code = -1
        val server = Thread {
            PrintStream(out, true, "UTF-8").use { o ->
                PrintStream(ByteArrayOutputStream(), true, "UTF-8").use { e -> code = cliMain(arrayOf("--mcp"), o, e, false, repo, input) }
            }
        }.apply { isDaemon = true; start() }
        fun send(line: String): Map<String, Any?> {
            val before = out.toString("UTF-8").count { it == '\n' }
            toServer.write((line + "\n").toByteArray(Charsets.UTF_8))
            toServer.flush()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (out.toString("UTF-8").count { it == '\n' } <= before) {
                check(System.nanoTime() < deadline) { "no answer to $line" }
                Thread.sleep(10)
            }
            return StrictJson(out.toString("UTF-8").split("\n")[before]).parse() as Map<String, Any?>
        }
        assertEquals(1, findings(structured(send(call("scan_changes", id = 1)))).size)
        file(".scannerignore", "a.env\n")
        assertEquals(0, findings(structured(send(call("scan_changes", id = 2)))).size)
        file(".secret-scanner.json", """{"failOn": "sometimes"}""")
        assertTrue(toolError(send(call("scan_changes", id = 3))).contains("failOn"))
        File(repo, ".secret-scanner.json").delete()
        assertEquals("complete", send(req(4, "ping")).obj("result")["resultType"])
        toServer.close()
        server.join(30_000)
        assertEquals(0, code)
    }

    // ---- the real process ----

    @Test
    fun theRealProcessSpeaksUtf8OnStdoutAndLeavesStderrEmpty() {
        file("src/tú.env", "AWS_ACCESS_KEY_ID=${Fake.AWS}\n")
        val java = File(System.getProperty("java.home"), "bin/java").path
        val cmd = listOf(java, "-Xmx256m", "-cp", System.getProperty("java.class.path"), "dev.gaphunter.scannercli.MainKt", "--mcp")
        val inFile = File.createTempFile("mcp-in", ".jsonl").apply { writeText(init() + "\n" + """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_changes"}}""" + "\n", Charsets.UTF_8) }
        val outFile = File.createTempFile("mcp-out", ".jsonl")
        val errFile = File.createTempFile("mcp-err", ".txt")
        try {
            val p = ProcessBuilder(cmd).directory(repo).redirectInput(inFile).redirectOutput(outFile).redirectError(errFile).start()
            check(p.waitFor(60, TimeUnit.SECONDS)) { "the server did not exit when stdin ended" }
            assertEquals(0, p.exitValue())
            assertEquals("", errFile.readText())
            val bytes = outFile.readBytes()
            val text = String(bytes, Charsets.UTF_8)
            assertFalse(text.contains('\r'))
            assertFalse(text.contains(Fake.AWS))
            val lines = text.split("\n").dropLast(1)
            assertEquals(2, lines.size)
            val s = structured(StrictJson(lines[1]).parse() as Map<String, Any?>)
            assertEquals(listOf("src/tú.env"), findings(s).map { it["file"] })
        } finally {
            inFile.delete(); outFile.delete(); errFile.delete()
        }
    }
}
