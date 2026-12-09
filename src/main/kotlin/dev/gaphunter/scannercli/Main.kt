package dev.gaphunter.scannercli

import java.io.File
import java.io.PrintStream
import java.nio.file.Files
import java.security.MessageDigest
import kotlin.system.exitProcess

internal const val VERSION = "0.6.0"

private val FORMATS = listOf("text", "sarif", "json", "markdown", "html")

/** The reports in plain language, written to be passed on: masked values only, in the language of --lang. */
private val OWNER_FORMATS = setOf("markdown", "html")

private data class Args(
    val paths: List<File>,
    val format: String,
    val outFile: File?,
    val failOn: String?,
    val noFail: Boolean,
    val bannerFlag: Boolean,
    val noBannerFlag: Boolean,
    val followExternalLinks: Boolean,
    val quiet: Boolean,
    val verbose: Boolean,
    val configFile: File?,
    val noConfig: Boolean,
    val excludes: List<String>,
    val maxFileSizeMb: Long?,
    val maxFindings: Int?,
    val reveal: Int?,
    val dryRun: Boolean,
    val expectSha256: String?,
    val staged: Boolean = false,
    val installHook: Boolean = false,
    val uninstallHook: Boolean = false,
    val lang: Lang? = null,
    val agentHook: String? = null,
    val mcp: Boolean = false,
)

/** Thrown to end a run with an exit code; caught only by [cliMain]. */
private class CliExit(val code: Int) : RuntimeException(null, null, false, false)

/** Where a run writes, and whether a real console is attached (`System.console() != null`). */
private class Io(val out: PrintStream, val err: PrintStream, val isConsole: Boolean)

/**
 * True when the console this process writes to decodes UTF-8 although the JVM would convert to another code page:
 * on Windows, when Git for Windows started this process (a hook, an alias), which `GIT_EXEC_PATH` shows: git.exe
 * sets it for every process it starts. git.exe switches the console's output code page to UTF-8 (65001) and leaves
 * the input code page as it was (850 or 1252 on a Spanish or Western Windows), and the JVM picks the console
 * encoding from the input code page. So a hook's "Todavía no está" reached a cmd or PowerShell window as
 * "Todava no est": the console dropped every accented letter. Java 21 has no supported way to read the output
 * code page itself. Git Bash on its own does not switch it, and keeps `GIT_EXEC_PATH` as an unexported shell
 * variable, so a tool run from Git Bash keeps the JVM's conversion.
 *
 * Known gap: a `GIT_EXEC_PATH` someone exports by hand, outside Git, gives UTF-8 too.
 */
internal fun consoleIsUtf8(
    windows: Boolean = System.getProperty("os.name").lowercase().startsWith("windows"),
    gitExecPath: String? = System.getenv("GIT_EXEC_PATH"),
): Boolean = windows && !gitExecPath.isNullOrBlank()

fun main(rawArgs: Array<String>) {
    val console = System.console() != null
    // Not a console (a pipe, a file, Git relaying a hook's output): always UTF-8. The JVM would otherwise use the
    // platform encoding, Windows-1252 on many Windows machines, which turned "tú" into an invalid byte in Git's
    // UTF-8 terminal and made a JSON or SARIF report with a non-ASCII path invalid. A real console keeps the
    // JVM's own conversion to the console's code page, except under Git for Windows' shell (see consoleIsUtf8).
    val utf8 = !console || consoleIsUtf8()
    val out = if (!utf8) System.out else PrintStream(java.io.BufferedOutputStream(java.io.FileOutputStream(java.io.FileDescriptor.out), 1 shl 16), false, "UTF-8")
    val err = if (!utf8) System.err else PrintStream(java.io.FileOutputStream(java.io.FileDescriptor.err), true, "UTF-8")
    val code = cliMain(rawArgs, out, err, console, input = System.`in`)
    out.flush()
    err.flush()
    if (code != 0) exitProcess(code)
}

/**
 * The whole CLI as a function that returns its exit code instead of ending the
 * process, so the tests run every argument and exit-code case in-process.
 * [workingDir] is where `.secret-scanner.json` and `.scannerignore` are looked
 * for and what report paths are relative to; the tests pass a temporary one.
 */
internal fun cliMain(
    rawArgs: Array<String>, out: PrintStream, err: PrintStream, isConsole: Boolean,
    workingDir: File = File("").absoluteFile,
    input: java.io.InputStream = java.io.InputStream.nullInputStream(),
): Int {
    val io = Io(out, err, isConsole)
    return try {
        execute(rawArgs, io, workingDir, input)
    } catch (e: CliExit) {
        e.code
    }
}

private fun execute(rawArgs: Array<String>, io: Io, workingDir: File, input: java.io.InputStream): Int {
    val args = parseArgs(rawArgs, io) ?: return 0
    fun inWd(f: File) = if (f.isAbsolute) f else File(workingDir, f.path)
    if (args.installHook || args.uninstallHook) return hook(args, io, workingDir)

    // ---- everything below is checked before a single file is read ----
    args.expectSha256?.let { expected ->
        val artifact = locateSelfArtifact()
            ?: pathError(io, "--expect-sha256: this run is not from a jar or a native executable, so there is no artifact to check")
        val actual = sha256Of(artifact.file)
        if (!actual.equals(expected, ignoreCase = true)) {
            pathError(io, "--expect-sha256: the running ${artifact.kind.label} is $actual, expected $expected; refusing to scan with an unexpected artifact")
        }
    }
    if (args.agentHook != null) return agentHook(args, io, workingDir, input)
    if (args.mcp) return mcp(args, io, workingDir, input)
    for (p in args.paths) if (!inWd(p).exists()) pathError(io, "path not found: ${consoleSafe(p.path)}")
    args.outFile?.let { o -> outFileProblem(inWd(o))?.let { pathError(io, it) } }

    // --staged reads the configuration and .scannerignore at the repository root, where a hook runs,
    // whichever subdirectory it was started from, because the staged paths are relative to that root.
    val repoTop = if (!args.staged) null else try {
        GitIndex.topLevel(workingDir)
    } catch (e: GitIndex.Failure) {
        pathError(io, "--staged needs a Git working tree: ${e.message}")
    }
    val base = repoTop ?: workingDir
    val config = loadConfig(args, io, base)
    val ignoreFile = File(base, ".scannerignore")
    val ignore = loadIgnore(args, io, config, ignoreFile)

    // The command line wins over the configuration file: --no-fail or --fail-on is the explicit, local choice.
    val failOn = when {
        args.noFail -> "none"
        args.failOn != null -> args.failOn
        // A commit hook that blocks on a false positive gets removed: by default it blocks on the exact formats
        // (high) and only reports the name + entropy guesses. The configuration or --fail-on can change that.
        else -> config.failOn ?: if (args.staged) "high" else "all"
    }
    val maxMb = args.maxFileSizeMb ?: config.maxFileSizeMb ?: ScanOptions.DEFAULT_MAX_FILE_MB
    val maxFindings = args.maxFindings ?: config.maxFindings
    val outReal = args.outFile?.let { Scanner.realPathOf(inWd(it)) }
    val options = ScanOptions(
        followExternalLinks = args.followExternalLinks || config.followExternalLinks == true,
        maxFileBytes = maxMb * 1024 * 1024,
        ignore = ignore,
        disabledRules = config.disableRules,
        skipRealPaths = setOfNotNull(outReal),
    )
    val roots = args.paths.map { p -> inWd(p) to displayPrefix(p, inWd(p), workingDir, args.paths.size) }

    if (args.dryRun) {
        dryRun(args, io, roots, options, config, ignoreFile, failOn, maxMb, maxFindings)
        return 0
    }

    // No banner in front of a commit hook's message either.
    val machineReadable = args.format != "text" || args.outFile != null || args.staged
    if (!args.quiet && Banner.shouldShow(args.bannerFlag, args.noBannerFlag, io.isConsole, machineReadable)) {
        io.out.println(Banner.TEXT)
        io.out.println()
    }

    val threshold = when (failOn) {
        "none" -> null
        "high" -> Severity.HIGH
        else -> Severity.MEDIUM  // "medium" and "all": every finding counts
    }
    val stats = ScanStats()
    val hits = if (repoTop != null) scanStaged(repoTop, options, stats, io) else Scanner.scanAll(roots, options, stats)
    val label = if (args.staged) "the staged files" else args.paths.joinToString(", ") { it.path }
    val view = View(
        reveal = args.reveal, maxFindings = maxFindings,
        stats = if (args.quiet && args.format == "text") null else stats,
        toolSha256 = if (args.format == "text") null else selfSha256(),
    )
    val output = when (args.format) {
        "sarif" -> renderSarif(hits, "", view)
        "json" -> renderJson(hits, view)
        "markdown" -> OwnerReport.render(hits, label, threshold, failOn, args.lang ?: Lang.EN, view)
        "html" -> OwnerReport.renderHtml(hits, label, threshold, failOn, args.lang ?: Lang.EN, view)
        else -> if (args.staged) renderStaged(hits, threshold, args.lang ?: Lang.EN, view, explainCommand()) else renderText(hits, label, view)
    }

    if (args.outFile != null) {
        try {
            inWd(args.outFile).writeText(output)
        } catch (e: java.io.IOException) {
            pathError(io, "cannot write --out file ${consoleSafe(args.outFile.path)}: ${e.message}")
        }
    } else {
        io.out.println(output)
    }

    if (!args.quiet) {
        printNotices(io, stats, args.verbose)
        // For SARIF, JSON or --out the numbers are inside the report; a short line on stderr keeps the CI log readable.
        if (args.format != "text" || args.outFile != null) {
            io.err.println("secret-scanner-cli: ${hits.size} finding(s) in ${consoleSafe(label)}")
            summaryLines(hits, stats).forEach { io.err.println(consoleSafe(it)) }
        }
    }

    return if (threshold != null && hits.any { it.severity >= threshold }) 1 else 0
}

/** `.scannerignore`, the configuration's `exclude` and `--exclude`, in that order. */
private fun loadIgnore(args: Args, io: Io, config: Config, ignoreFile: File): IgnoreRules = try {
    var rules = IgnoreRules.NONE
    if (!args.noConfig && ignoreFile.isFile) rules = rules.plus(IgnoreRules.parse(ignoreFile.readLines(), ".scannerignore"))
    config.exclude.forEachIndexed { n, p -> rules = rules.plus(IgnoreRules.single(p, "${config.source}: exclude[$n]")) }
    args.excludes.forEach { p -> rules = rules.plus(IgnoreRules.single(p, "--exclude")) }
    rules
} catch (e: IgnoreRules.Invalid) {
    pathError(io, e.message ?: "invalid exclusion pattern")
} catch (e: java.io.IOException) {
    pathError(io, "cannot read .scannerignore: ${e.message}")
}

/**
 * Scans the staged content of every staged regular file. Unlike a folder scan, the file extension
 * and the build and dependency folders don't matter: a file being committed is scanned (a `.env.local`
 * or a `node_modules` file included), and the binary sniff still skips binary content.
 */
private fun scanStaged(top: File, options: ScanOptions, stats: ScanStats, io: Io): List<ScanHit> {
    val started = System.nanoTime()
    val hits = mutableListOf<ScanHit>()
    try {
        // IgnoreRules.matches checks every directory above the file too, as the folder walk would.
        val toRead = GitIndex.staged(top).filter { s ->
            if (options.ignore.matches(s.path, isDirectory = false)) { stats.excluded++; false } else true
        }
        GitIndex.readBlobs(top, toRead.map { it.blob }, options.maxFileBytes) { n, content, _ ->
            val file = toRead[n]
            if (content == null) stats.tooLarge += file.path
            else hits += Scanner.scanBlob(content, file.path.substringAfterLast('/'), file.path, options, stats)
        }
    } catch (e: GitIndex.Failure) {
        pathError(io, "--staged: ${e.message}")
    }
    stats.durationMs = (System.nanoTime() - started) / 1_000_000
    return hits
}

/**
 * `--agent-hook claude-code`: reads one `PreToolUse` call from [input] and exits 2, with the reason on stderr, when
 * the file it writes would gain a secret at the `--fail-on` level (high by default, as for `--staged`). Exit 0 lets
 * the call go ahead. Every error exits 2 too, which blocks the call: a hook that cannot check a write does not let it
 * through. The configuration and `.scannerignore` are read from the session's `cwd`.
 */
private fun agentHook(args: Args, io: Io, workingDir: File, input: java.io.InputStream): Int {
    val bytes = readCapped(input, AgentHook.MAX_INPUT_BYTES)
        ?: pathError(io, "--agent-hook: the hook input is over ${AgentHook.MAX_INPUT_BYTES / (1024 * 1024)} MB, so it was not checked; blocked")
    val call = try {
        AgentHook.parse(String(bytes, Charsets.UTF_8), ::readTextOrNull)
    } catch (e: AgentHook.BadInput) {
        pathError(io, "--agent-hook: ${e.message}; blocked")
    }
    val change = call.change ?: return 0
    val base = call.cwd?.takeIf { it.isDirectory } ?: workingDir
    val config = loadConfig(args, io, base)
    val ignore = loadIgnore(args, io, config, File(base, ".scannerignore"))
    val failOn = when {
        args.noFail -> "none"
        args.failOn != null -> args.failOn
        else -> config.failOn ?: "high"
    }
    val threshold = when (failOn) {
        "none" -> return 0
        "high" -> Severity.HIGH
        else -> Severity.MEDIUM
    }
    val maxMb = args.maxFileSizeMb ?: config.maxFileSizeMb ?: ScanOptions.DEFAULT_MAX_FILE_MB
    val options = ScanOptions(maxFileBytes = maxMb * 1024 * 1024, ignore = ignore, disabledRules = config.disableRules)

    val absolute = change.file.absoluteFile.normalize()
    val inside = Scanner.isWithin(absolute.path, base.absoluteFile.normalize().path)
    val display = if (inside) absolute.relativeTo(base.absoluteFile.normalize()).path.replace(File.separatorChar, '/')
    else absolute.path.replace(File.separatorChar, '/')
    // Exclusion patterns are relative to the project; a file outside it is always checked.
    if (inside && ignore.matches(display, isDirectory = false)) return 0
    val size = change.after.toByteArray(Charsets.UTF_8).size.toLong()
    if (options.maxFileBytes > 0 && size > options.maxFileBytes) {
        pathError(io, "--agent-hook: ${consoleSafe(display)} would be ${size / (1024 * 1024)} MB, over the $maxMb MB limit, so it was not checked; " +
            "blocked (--max-file-size or maxFileSizeMb raises the limit)")
    }
    val blocking = AgentHook.newFindings(change, display, options).filter { it.severity >= threshold }
    if (blocking.isEmpty()) return 0
    io.err.println(renderAgentBlock(blocking, change, display, args.lang ?: Lang.EN, args.maxFindings, explainCommand()))
    return 2
}

/**
 * `--mcp [folder]`: serves the Git repository that holds the folder until stdin closes. The configuration and
 * `.scannerignore` at the repository root are checked before the first message, so an invalid one stops the server
 * with exit 2, and read again for each scan, so a fix applies without a restart. stdout carries only protocol messages.
 */
private fun mcp(args: Args, io: Io, workingDir: File, input: java.io.InputStream): Int {
    val start = args.paths.single().let { if (it.isAbsolute) it else File(workingDir, it.path) }
    if (!start.isDirectory) pathError(io, "--mcp needs a folder: ${consoleSafe(args.paths.single().path)} is not one")
    val top = try {
        GitIndex.topLevel(start)
    } catch (e: GitIndex.Failure) {
        pathError(io, "--mcp needs a Git working tree: ${e.message}")
    }
    fun prepare(log: Io): McpServer.Scan {
        val config = loadConfig(args, log, top)
        val ignore = loadIgnore(args, log, config, File(top, ".scannerignore"))
        val failOn = when {
            args.noFail -> "none"
            args.failOn != null -> args.failOn
            else -> config.failOn ?: "high"
        }
        val threshold = when (failOn) {
            "none" -> null
            "high" -> Severity.HIGH
            else -> Severity.MEDIUM
        }
        val maxMb = args.maxFileSizeMb ?: config.maxFileSizeMb ?: ScanOptions.DEFAULT_MAX_FILE_MB
        val options = ScanOptions(maxFileBytes = maxMb * 1024 * 1024, ignore = ignore, disabledRules = config.disableRules)
        return McpServer.Scan(options, failOn, threshold, args.maxFindings ?: config.maxFindings ?: McpServer.DEFAULT_MAX_FINDINGS)
    }
    prepare(io)
    val server = McpServer(
        top, args.lang ?: Lang.EN,
        prepare = {
            val captured = java.io.ByteArrayOutputStream()
            val quiet = Io(PrintStream(java.io.OutputStream.nullOutputStream()), PrintStream(captured, true, "UTF-8"), false)
            try {
                prepare(quiet)
            } catch (e: CliExit) {
                throw McpServer.ToolFailure(captured.toString("UTF-8").trim().removePrefix("secret-scanner-cli: "))
            }
        },
        out = io.out,
        log = { io.err.println("secret-scanner-cli: ${consoleSafe(it)}") },
    )
    server.serve(input)
    return 0
}

/** All of [input], or null when it holds more than [limit] bytes. */
private fun readCapped(input: java.io.InputStream, limit: Long): ByteArray? {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(64 * 1024)
    var total = 0L
    while (true) {
        val n = input.read(buf)
        if (n < 0) return out.toByteArray()
        total += n
        if (total > limit) return null
        out.write(buf, 0, n)
    }
}

/** A file's text as UTF-8 without a leading byte-order mark, or null when it is not a readable file. */
private fun readTextOrNull(file: File): String? = try {
    if (!file.isFile || file.length() > AgentHook.MAX_INPUT_BYTES) null else file.readText(Charsets.UTF_8).removePrefix("\uFEFF")
} catch (e: Exception) {
    null
}

/** `--install-hook` / `--uninstall-hook`, on the repository in [workingDir]. */
private fun hook(args: Args, io: Io, workingDir: File): Int {
    val flag = if (args.installHook) "--install-hook" else "--uninstall-hook"
    val hooksDir = try {
        GitIndex.topLevel(workingDir)
        GitIndex.hooksDir(workingDir)
    } catch (e: GitIndex.Failure) {
        pathError(io, "$flag needs a Git working tree: ${e.message}")
    }
    if (args.uninstallHook) {
        return when (val r = HookInstaller.uninstall(hooksDir)) {
            is HookInstaller.Result.Removed -> { io.out.println("secret-scanner-cli: removed the pre-commit hook at ${consoleSafe(r.file.path)}"); 0 }
            is HookInstaller.Result.NothingToRemove -> { io.out.println("secret-scanner-cli: no pre-commit hook at ${consoleSafe(r.file.path)}; nothing to remove"); 0 }
            is HookInstaller.Result.Refused -> pathError(io, "--uninstall-hook left ${consoleSafe(r.file.path)} as it is: ${r.reason}")
            is HookInstaller.Result.Installed -> error("unreachable")
        }
    }
    val artifact = locateSelfArtifact()
        ?: pathError(io, "--install-hook: this run is not from a jar or a native executable, so there is nothing for the hook to run")
    val launcher = when (artifact.kind) {
        SelfArtifact.Kind.JAR -> {
            val bin = File(System.getProperty("java.home"), "bin")
            val java = listOf("java.exe", "java").map { File(bin, it) }.firstOrNull { it.isFile }
                ?: pathError(io, "--install-hook: no java executable in ${consoleSafe(bin.path)}")
            listOf(java.absolutePath, "-jar", artifact.file.absolutePath)
        }
        SelfArtifact.Kind.NATIVE -> listOf(artifact.file.absolutePath)
    }
    // The hook pins this artifact's SHA-256: a jar or executable swapped behind the hook's back is refused (exit 2).
    val command = launcher + listOf("--staged", "--expect-sha256", sha256Of(artifact.file)) +
        (args.lang?.let { listOf("--lang", it.code) } ?: emptyList())
    return when (val r = HookInstaller.install(hooksDir, command)) {
        is HookInstaller.Result.Installed -> {
            io.out.println("secret-scanner-cli: ${if (r.replaced) "updated" else "installed"} the pre-commit hook at ${consoleSafe(r.file.path)}")
            io.out.println("secret-scanner-cli: every commit now scans what is staged and stops when it finds an exact credential format;")
            io.out.println("secret-scanner-cli: --fail-on or failOn in .secret-scanner.json changes that. --uninstall-hook removes the hook.")
            0
        }
        is HookInstaller.Result.Refused -> {
            io.err.println("secret-scanner-cli: --install-hook left ${consoleSafe(r.file.path)} as it is: ${r.reason}.")
            io.err.println("secret-scanner-cli: to run the scan from that hook, add this line to it:")
            io.err.println("  " + consoleSafe(command.joinToString(" ") { HookInstaller.shellQuote(it) }))
            throw CliExit(2)
        }
        else -> error("unreachable")
    }
}

/**
 * The prefix a root's files get in the report: relative to [workingDir] when the
 * root is inside it (`src/Config.kt` when scanning `src`, which Code Scanning
 * resolves against the repository root); otherwise relative to the root, plus the
 * root's own name when several roots are scanned, so two `.env` files from two
 * different folders are never reported as the same path.
 */
private fun displayPrefix(given: File, root: File, workingDir: File, rootCount: Int): String {
    val prefix = sarifUriPrefix(root, workingDir)
    if (prefix.isNotEmpty()) return prefix
    val dir = if (root.isFile) root.absoluteFile.parentFile else root.absoluteFile
    val insideWd = dir != null && Scanner.isWithin(dir.normalize().path, workingDir.absoluteFile.normalize().path)
    if (insideWd || rootCount == 1) return ""
    return if (root.isFile) "" else root.absoluteFile.normalize().name + "/"
}

private fun loadConfig(args: Args, io: Io, workingDir: File): Config {
    if (args.noConfig) return Config()
    val file = args.configFile?.let { if (it.isAbsolute) it else File(workingDir, it.path) } ?: File(workingDir, Config.FILE_NAME)
    if (!file.isFile) {
        if (args.configFile != null) pathError(io, "--config file not found: ${consoleSafe(args.configFile.path)}")
        return Config()
    }
    return try {
        Config.load(file).copy(source = args.configFile?.path ?: Config.FILE_NAME)
    } catch (e: Config.Invalid) {
        pathError(io, consoleSafe(e.message ?: "invalid configuration"))
    }
}

private const val NOTICE_LIMIT = 5

/** Skipped links and files, one block per reason: the first five, then a count, unless --verbose lists them all. */
private fun printNotices(io: Io, stats: ScanStats, verbose: Boolean) {
    fun block(items: List<String>, what: String, hint: String) {
        if (items.isEmpty()) return
        val listed = if (verbose) items else items.take(NOTICE_LIMIT)
        val more = items.size - listed.size
        val tail = if (more > 0) " and $more more (--verbose lists them all)" else ""
        io.err.println("secret-scanner-cli: skipped ${items.size} $what: ${listed.joinToString(", ") { consoleSafe(it) }}$tail$hint")
    }
    block(stats.externalLinks, "link(s) that lead outside the scanned folder", " (--follow-external-links scans them)")
    block(stats.tooLarge, "file(s) over the size limit", " (--max-file-size raises it)")
    block(stats.binary, "binary file(s)", "")
    block(stats.unreadable, "unreadable file(s)", "")
    if (verbose) block(stats.decodedAsUtf16, "file(s) read as UTF-16 without a byte-order mark", "")
}

private fun dryRun(
    args: Args, io: Io, roots: List<Pair<File, String>>, options: ScanOptions, config: Config, ignoreFile: File,
    failOn: String, maxMb: Long, maxFindings: Int?,
) {
    val stats = ScanStats()
    var files = 0
    var tooLarge = 0
    for ((root, prefix) in roots) {
        if (root.isFile) { files++; continue }
        Scanner.walk(root, prefix, options, stats) { f, _ ->
            if (options.maxFileBytes > 0 && f.length() > options.maxFileBytes) tooLarge++ else files++
        }
    }
    val disabled = config.disableRules
    io.out.println("secret-scanner-cli $VERSION: dry run, no file content was read")
    io.out.println("paths: ${args.paths.joinToString(", ") { consoleSafe(it.path) }}")
    io.out.println("format: ${args.format}; fail on: $failOn; max file size: ${if (maxMb == 0L) "no limit" else "$maxMb MB"}; " +
        "max findings: ${maxFindings ?: "all"}${args.outFile?.let { "; report to ${consoleSafe(it.path)}" } ?: ""}")
    io.out.println("configuration: ${config.source ?: "none"}; ignore file: ${if (!args.noConfig && ignoreFile.isFile) ".scannerignore" else "none"}; " +
        "exclusion patterns: ${options.ignore.size}")
    io.out.println("rules: ${SecretDetector.KINDS.size - disabled.size} enabled" + (if (disabled.isEmpty()) "" else ", disabled: ${disabled.sorted().joinToString()}"))
    io.out.println("files that would be read: $files; over the size limit: $tooLarge; excluded: ${stats.excluded}; " +
        "links outside the folder: ${stats.externalLinks.size}")
}

private fun parseArgs(rawArgs: Array<String>, io: Io): Args? {
    val paths = mutableListOf<File>()
    val single = HashMap<String, String>()
    val switches = HashSet<String>()
    val excludes = mutableListOf<String>()

    fun value(i: Int, flag: String): String {
        val v = rawArgs.getOrNull(i) ?: usageError(io, "$flag needs a value")
        // `--out --no-fail` used to write a file literally named "--no-fail" and drop the flag the user meant.
        if (v.startsWith("--")) usageError(io, "$flag needs a value, got the flag '$v'")
        return v
    }

    fun once(flag: String, v: String) {
        if (single.put(flag, v) != null) usageError(io, "$flag was given twice")
    }

    var i = 0
    while (i < rawArgs.size) {
        when (val arg = rawArgs[i]) {
            "--format", "--out", "--fail-on", "--config", "--max-file-size", "--max-findings", "--reveal", "--expect-sha256",
            "--explain", "--lang", "--agent-hook" ->
                once(arg, value(++i, arg))
            "--exclude" -> excludes += value(++i, arg)
            "--no-fail", "--banner", "--no-banner", "--follow-external-links", "--quiet", "--verbose", "--no-config", "--dry-run",
            "--staged", "--install-hook", "--uninstall-hook", "--mcp" -> {
                if (!switches.add(arg)) usageError(io, "$arg was given twice")
            }
            "--version" -> { io.out.println("secret-scanner-cli $VERSION"); return null }
            "--self-sha256" -> {
                val artifact = locateSelfArtifact() ?: pathError(io, "--self-sha256: this run is not from a jar or a native executable")
                val name = if (artifact.kind == SelfArtifact.Kind.JAR) "secret-scanner-cli-$VERSION.jar" else consoleSafe(artifact.file.name)
                io.out.println("${sha256Of(artifact.file)}  $name")
                return null
            }
            "-h", "--help" -> {
                if (Banner.shouldShow("--banner" in switches, "--no-banner" in switches, io.isConsole, machineReadable = false)) {
                    io.out.println(Banner.TEXT)
                    io.out.println()
                }
                printHelp(io.out)
                return null
            }
            else -> {
                if (arg.startsWith("-") && arg != "-") usageError(io, "unknown flag '$arg'")
                if (arg.isEmpty()) usageError(io, "an empty path was given")
                paths += File(arg)
            }
        }
        i++
    }

    fun conflict(a: String, b: String) {
        val has = { f: String -> f in switches || f in single }
        if (has(a) && has(b)) usageError(io, "$a and $b cannot be used together")
    }
    conflict("--banner", "--no-banner")
    conflict("--quiet", "--verbose")
    conflict("--no-fail", "--fail-on")
    conflict("--config", "--no-config")

    val lang = single["--lang"]?.let { code ->
        Lang.parse(code) ?: usageError(io, "unknown --lang '${consoleSafe(code)}' (expected ${Lang.entries.joinToString("|") { it.code }})")
    }
    single["--explain"]?.let { rule ->
        // --explain prints and exits: a scan flag or a path next to it would be silently ignored, so it is refused.
        val extra = (single.keys - setOf("--explain", "--lang")) + (switches - setOf("--banner", "--no-banner"))
        if (extra.isNotEmpty()) usageError(io, "--explain takes no other option (got ${extra.sorted().joinToString()})")
        if (paths.isNotEmpty()) usageError(io, "--explain takes a rule id, not a path (got ${consoleSafe(paths.first().path)})")
        explain(io, rule, lang ?: Lang.EN)
        return null
    }
    conflict("--install-hook", "--uninstall-hook")
    for (flag in listOf("--install-hook", "--uninstall-hook").filter { it in switches }) {
        // They act on the repository in the working directory; any other option would be ignored, so it is refused.
        val allowed = if (flag == "--install-hook") setOf("--lang") else emptySet()
        val extra = (single.keys - allowed) + (switches - setOf(flag, "--banner", "--no-banner"))
        if (extra.isNotEmpty()) usageError(io, "$flag takes no other option${if (allowed.isEmpty()) "" else " than --lang"} (got ${extra.sorted().joinToString()})")
        if (paths.isNotEmpty()) usageError(io, "$flag works on the repository you run it in and takes no path (got ${consoleSafe(paths.first().path)})")
    }
    single["--agent-hook"]?.let { target ->
        if (target !in AgentHook.TARGETS) usageError(io, "unknown --agent-hook '${consoleSafe(target)}' (expected ${AgentHook.TARGETS.joinToString("|")})")
        // It reads one tool call from stdin and answers with its exit code: an option that does not change that check
        // would be silently ignored, so it is refused.
        val allowed = setOf("--agent-hook", "--lang", "--fail-on", "--no-fail", "--config", "--no-config", "--max-file-size",
            "--max-findings", "--expect-sha256")
        val extra = (single.keys - allowed) + (switches - allowed)
        if (extra.isNotEmpty()) usageError(io, "--agent-hook takes only --lang, --fail-on, --no-fail, --config, --no-config, --exclude, " +
            "--max-file-size, --max-findings and --expect-sha256 (got ${extra.sorted().joinToString()})")
        if (paths.isNotEmpty()) usageError(io, "--agent-hook reads the tool call from stdin and takes no path (got ${consoleSafe(paths.first().path)})")
    }
    val staged = "--staged" in switches
    if (staged) {
        if (paths.isNotEmpty()) usageError(io, "--staged scans what is staged in the current repository and takes no path (got ${consoleSafe(paths.first().path)})")
        for (f in listOf("--dry-run", "--follow-external-links")) if (f in switches) usageError(io, "$f does not apply to --staged")
    }
    if ("--mcp" in switches) {
        // It answers tool calls on stdin and stdout until stdin closes: an option that does not change a scan
        // would be silently ignored, so it is refused.
        val allowed = setOf("--mcp", "--lang", "--fail-on", "--no-fail", "--config", "--no-config", "--max-file-size",
            "--max-findings", "--expect-sha256")
        val extra = (single.keys - allowed) + (switches - allowed)
        if (extra.isNotEmpty()) usageError(io, "--mcp takes only --lang, --fail-on, --no-fail, --config, --no-config, --exclude, " +
            "--max-file-size, --max-findings, --expect-sha256 and one folder (got ${extra.sorted().joinToString()})")
        if (paths.size > 1) usageError(io, "--mcp serves one repository and takes at most one folder (got ${paths.size})")
    }
    val format = single["--format"] ?: "text"
    if (format !in FORMATS) usageError(io, "unknown --format '$format' (expected ${FORMATS.joinToString("|")})")
    if (lang != null && !staged && "--install-hook" !in switches && "--agent-hook" !in single && "--mcp" !in switches && format !in OWNER_FORMATS) {
        usageError(io, "--lang applies only to --explain, --staged, --install-hook, --agent-hook, --mcp, --format markdown and --format html")
    }
    // These reports are written to be passed on (a job summary, a comment, an email): they never show more than the masked view.
    if (format in OWNER_FORMATS && "--reveal" in single) usageError(io, "--reveal does not apply to --format $format, which only ever shows masked values")
    val failOn = single["--fail-on"]?.also {
        if (it !in Config.FAIL_ON_VALUES) usageError(io, "unknown --fail-on '$it' (expected ${Config.FAIL_ON_VALUES.joinToString("|")})")
    }
    fun number(flag: String, min: Long, max: Long): Long? = single[flag]?.let { v ->
        val n = v.toLongOrNull() ?: usageError(io, "$flag needs a whole number, got '$v'")
        if (n < min || n > max) usageError(io, "$flag must be between $min and $max, got $n")
        n
    }
    val maxFileSize = number("--max-file-size", 0, 1_000_000)
    val maxFindings = number("--max-findings", 1, Int.MAX_VALUE.toLong())?.toInt()
    val reveal = number("--reveal", 1, Mask.MAX_REVEAL.toLong())?.toInt()
    val expect = single["--expect-sha256"]?.also {
        if (!Regex("[0-9a-fA-F]{64}").matches(it)) usageError(io, "--expect-sha256 needs a 64-character hex SHA-256, got '${consoleSafe(it)}'")
    }
    if ("--dry-run" in switches && "--reveal" in single) usageError(io, "--reveal has nothing to show in a --dry-run")
    if (paths.isEmpty()) paths += File(".")

    return Args(
        paths = paths, format = format, outFile = single["--out"]?.let { File(it) }, failOn = failOn,
        noFail = "--no-fail" in switches, bannerFlag = "--banner" in switches, noBannerFlag = "--no-banner" in switches,
        followExternalLinks = "--follow-external-links" in switches, quiet = "--quiet" in switches, verbose = "--verbose" in switches,
        configFile = single["--config"]?.let { File(it) }, noConfig = "--no-config" in switches, excludes = excludes,
        maxFileSizeMb = maxFileSize, maxFindings = maxFindings, reveal = reveal, dryRun = "--dry-run" in switches,
        expectSha256 = expect, staged = staged, installHook = "--install-hook" in switches,
        uninstallHook = "--uninstall-hook" in switches, lang = lang, agentHook = single["--agent-hook"],
        mcp = "--mcp" in switches,
    )
}

/** `--explain <RULE>`: what the rule finds, why it matters and what to do, in [lang]. Case does not matter. */
private fun explain(io: Io, rule: String, lang: Lang) {
    val id = rule.trim().uppercase()
    val r = RemediationCatalog.of(id, lang)
        ?: usageError(io, "unknown rule '${consoleSafe(rule)}' for --explain (rules: ${RemediationCatalog.RULE_IDS.joinToString(", ")})")
    io.out.println(renderExplanation(id, r, lang))
}

internal fun renderExplanation(id: String, r: Remediation, lang: Lang): String {
    val severity = SecretDetector.RULES[id]?.second?.label ?: ""
    val (riskLabel, stepsLabel) = if (lang == Lang.EN) "Risk" to "What to do" else "Riesgo" to "Qué hacer"
    val lines = mutableListOf("$id ($severity): ${r.title}.", "", "$riskLabel: ${r.risk}", "", "$stepsLabel:")
    r.steps.forEachIndexed { n, s -> lines += "  ${n + 1}. $s" }
    return lines.joinToString("\n")
}

private val WINDOWS_RESERVED = Regex("""(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$""")
private val WINDOWS_INVALID = Regex("""[<>:"|?*\u0000-\u001f]""")

/**
 * Why [out] can't be written, or null when it can. Checked before the scan, so a
 * bad --out never costs a whole scan and never surfaces as exit 1, the code that
 * means "findings". On Windows a reserved device name (`con.sarif`, `nul.json`)
 * used to send the report to the console device, exit 1 and no file.
 */
internal fun outFileProblem(out: File, isWindows: Boolean = System.getProperty("os.name").lowercase().startsWith("windows")): String? {
    val name = out.name
    if (out.isDirectory) return "--out points to a directory, not a file: ${consoleSafe(out.path)}"
    if (isWindows) {
        if (WINDOWS_RESERVED.matches(name)) return "--out uses '${consoleSafe(name)}', a reserved device name on Windows"
        if (WINDOWS_INVALID.containsMatchIn(name)) return "--out file name '${consoleSafe(name)}' has a character Windows does not allow (<>:\"|?*)"
    }
    val parent = out.absoluteFile.parentFile
    if (parent != null && !parent.isDirectory) return "--out directory does not exist: ${consoleSafe(parent.path)}"
    if (out.exists()) {
        if (!Files.isWritable(out.toPath())) return "--out file is not writable: ${consoleSafe(out.path)}"
        return null
    }
    // A probe file proves the directory accepts a new file (permissions, a read-only mount), then goes away.
    return try {
        val probe = File.createTempFile(".secret-scanner-probe", ".tmp", parent)
        probe.delete()
        null
    } catch (e: Exception) {
        "--out directory is not writable: ${consoleSafe(parent?.path ?: out.path)} (${e.message})"
    }
}

/** The file this code runs from: the jar on a JVM, the executable itself in a native image. */
internal data class SelfArtifact(val file: File, val kind: Kind) {
    enum class Kind(val label: String) { JAR("jar"), NATIVE("executable") }
}

/** True only inside a GraalVM native image at run time (the property is set by the image, never by a JVM). */
internal fun isNativeImage(): Boolean = System.getProperty("org.graalvm.nativeimage.imagecode") == "runtime"

/**
 * Finds the artifact to hash for --self-sha256, --expect-sha256 and the reports.
 *
 * Each mode looks in one place only and never falls back to the other: on a JVM
 * the process executable is `java`, so hashing it would let any jar pass a check
 * pinned to the JDK; in a native image there is no jar, and a code source that
 * points somewhere else must not stand in for the binary. Anything not found is
 * null, which the command line turns into exit 2.
 */
internal fun locateSelfArtifact(
    nativeImage: Boolean = isNativeImage(),
    executable: () -> String? = { ProcessHandle.current().info().command().orElse(null) },
    codeSource: () -> File? = { File(Scanner::class.java.protectionDomain.codeSource.location.toURI()) },
): SelfArtifact? {
    if (nativeImage) {
        val path = try { executable() } catch (e: Exception) { null }
        if (path.isNullOrBlank()) return null
        val file = File(path)
        return if (file.isFile) SelfArtifact(file, SelfArtifact.Kind.NATIVE) else null
    }
    val file = try { codeSource() } catch (e: Exception) { null } ?: return null
    return if (file.isFile && file.name.endsWith(".jar")) SelfArtifact(file, SelfArtifact.Kind.JAR) else null
}

/** SHA-256 of the artifact this code runs from, or null when there is none (tests and IDEs run from classes). */
internal fun selfSha256(): String? = locateSelfArtifact()?.let { sha256Of(it.file) }

internal fun sha256Of(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { input ->
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            digest.update(buf, 0, n)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

private fun pathError(io: Io, message: String): Nothing {
    io.err.println("secret-scanner-cli: $message")
    throw CliExit(2)
}

private fun usageError(io: Io, message: String): Nothing {
    io.err.println("secret-scanner-cli: $message")
    // Help goes to stderr on a usage error, so `... --format sarif > out.sarif`
    // with a typo leaves no help text inside the file a later step parses.
    printHelp(io.err)
    throw CliExit(2)
}

private fun printHelp(stream: PrintStream) {
    stream.println(
        """
        secret-scanner-cli $VERSION -- local, offline secret scanning
        (ported from Gap Hunter Labs' api-security-companion detection engine)

        Usage: secret-scanner-cli [path...] [options]

          path...             Directories and/or files to scan (default: current directory)
          --format <fmt>      Output format: text (default), sarif, json, markdown or
                              html (markdown and html: a plain-language report with
                              masked values only; html is one page to send or print)
          --out <file>        Write the report to a file instead of stdout
          --fail-on <level>   Exit 1 only for findings at this severity or above:
                              all (default), medium, high, or none
          --no-fail           Always exit 0 (same as --fail-on none)
          --quiet             Only findings and errors: no banner, summary or notices
          --verbose           List every skipped file and link, and the run's numbers
                              (images, archives and other binary formats are not listed)
          --config <file>     Read this JSON configuration instead of ./.secret-scanner.json
          --no-config         Ignore ./.secret-scanner.json and ./.scannerignore
          --exclude <glob>    Leave out matching paths (repeatable; gitignore-style)
          --max-file-size <MB>
                              Skip larger files (default 25, 0 = no limit)
          --max-findings <N>  List at most N findings (the exit code still counts all)
          --reveal <N>        Show the first N characters of each secret (1-64);
                              by default only a masked view like abcd...wxyz
          --dry-run           Check flags, configuration and paths, count the files
                              that would be read, and exit without reading them
          --follow-external-links
                              Also scan through links (symlinks, junctions) that lead
                              outside the scanned folder; not followed by default
          --staged            Scan what is staged for the next commit (the Git index,
                              not the files on disk) and say what to do before
                              committing; blocks on high findings unless --fail-on
                              or failOn says otherwise
          --install-hook      Install a Git pre-commit hook that runs --staged
          --uninstall-hook    Remove that hook (never a hook it did not write)
          --explain <RULE>    Print what a rule finds, why it matters and how to fix it,
                              then exit (for example --explain AWS_ACCESS_KEY)
          --agent-hook claude-code
                              Run as a Claude Code PreToolUse hook on Write and Edit:
                              read the tool call from stdin and exit 2 (block it)
                              when it would add a secret to the file; high findings
                              by default, as for --staged
          --mcp [folder]      Run as an MCP server on stdin and stdout for the Git
                              repository that holds the folder (default: the current
                              one). Tools: scan_changes (the secrets that uncommitted
                              changes add, masked) and explain_rule
          --lang <code>       Language of --explain, --staged, the hook, --agent-hook,
                              --mcp, --format markdown and html: en (default) or es
          --self-sha256       Print the SHA-256 of this jar or executable and exit
          --expect-sha256 <hex>
                              Refuse to scan (exit 2) unless this jar or executable
                              has that SHA-256
          --banner            Always print the startup banner
          --no-banner         Never print the startup banner
          --version           Print version and exit
          -h, --help          Print this help and exit

        Severity: exact credential formats are high; a high-entropy value assigned
        to a credential name, a bcrypt hash and a Google API key are medium.

        Exit codes: 0 = no findings at the --fail-on level, 1 = findings at that level,
        2 = usage, configuration or path error (always before any file is read).
        """.trimIndent()
    )
}
