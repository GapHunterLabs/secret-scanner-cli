package dev.gaphunter.scannercli

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.concurrent.TimeUnit

/**
 * Reads what is staged for the next commit, from the Git index itself: with a
 * partly staged file, the working tree and the commit differ, and the commit is
 * what leaks.
 *
 * git runs with the inherited environment on purpose. Inside a pre-commit hook
 * that carries `GIT_INDEX_FILE`, the temporary index `git commit -a` and
 * `git commit <path>` build, so the scan sees exactly what that commit will hold.
 * Paths never reach git as arguments: blobs are named by id, and paths come
 * back NUL-separated (`-z`), so a space, a quote, a newline or a leading `-`
 * in a file name changes nothing.
 */
internal object GitIndex {

    class Failure(message: String) : Exception(message)

    /** A staged regular file: its path from the repository root (`/`-separated) and the id of its staged blob. */
    data class Staged(val path: String, val blob: String)

    private const val TIMEOUT_MINUTES = 10L

    /** The largest blob read into memory, whatever `--max-file-size` says. */
    internal const val MAX_IN_MEMORY = Int.MAX_VALUE.toLong() - 8

    /** Modes of regular files. A symlink (120000) holds a path and a submodule (160000) a commit id: neither is read. */
    private val REGULAR_FILE_MODES = setOf("100644", "100755")

    /** The repository's top-level directory, or [Failure] outside a working tree (not a repository, a bare one, inside `.git`). */
    fun topLevel(dir: File): File {
        val out = String(git(dir, listOf("rev-parse", "--show-toplevel")), Charsets.UTF_8).trim()
        if (out.isEmpty()) throw Failure("git did not report the repository's top-level directory")
        return File(out)
    }

    /** Where Git looks for hooks: `.git/hooks`, or `core.hooksPath` when it is set. Relative paths are resolved against [dir]. */
    fun hooksDir(dir: File): File {
        val out = String(git(dir, listOf("rev-parse", "--git-path", "hooks")), Charsets.UTF_8).trim()
        val f = File(out)
        return if (f.isAbsolute) f else File(dir, out)
    }

    /** Files added, copied, modified or changed in type in the index, compared with HEAD (or with nothing before the first commit). */
    fun staged(top: File): List<Staged> =
        parseRawDiff(git(top, listOf(
            "diff", "--cached", "--raw", "-z", "--no-renames", "--no-abbrev", "--no-ext-diff",
            "--ignore-submodules=all", "--diff-filter=ACMT",
        )))

    /**
     * Parses `git diff --raw -z` output: `:<old mode> <new mode> <old id> <new id> <status>` NUL `<path>` NUL,
     * repeated. Only entries whose new mode is a regular file are kept. Anything that does not have
     * this shape is a [Failure], never a silently shorter list.
     */
    internal fun parseRawDiff(raw: ByteArray): List<Staged> {
        val fields = splitNul(raw)
        if (fields.size % 2 != 0) throw Failure("unexpected output from git diff --raw: ${fields.size} fields")
        val out = mutableListOf<Staged>()
        for (i in fields.indices step 2) {
            val meta = String(fields[i], Charsets.UTF_8)
            val parts = meta.split(' ')
            if (!meta.startsWith(":") || parts.size != 5) throw Failure("unexpected entry from git diff --raw: ${consoleSafe(meta.take(120))}")
            val newMode = parts[1]
            val newId = parts[3]
            if (!Regex("[0-9a-f]{40}|[0-9a-f]{64}").matches(newId)) throw Failure("unexpected blob id from git diff --raw: ${consoleSafe(newId.take(80))}")
            if (newMode !in REGULAR_FILE_MODES) continue
            val path = String(fields[i + 1], Charsets.UTF_8)
            if (path.isEmpty()) throw Failure("git diff --raw reported an empty path")
            out += Staged(path, newId)
        }
        return out
    }

    private fun splitNul(raw: ByteArray): List<ByteArray> {
        val out = mutableListOf<ByteArray>()
        var start = 0
        for (i in raw.indices) {
            if (raw[i] == 0.toByte()) {
                out += raw.copyOfRange(start, i)
                start = i + 1
            }
        }
        // Every field git writes ends in NUL; trailing bytes without one mean the output was cut.
        if (start != raw.size) throw Failure("git diff --raw output does not end with NUL")
        return out
    }

    /**
     * Streams the blobs through one `git cat-file --batch` and calls [onBlob] for each, in order.
     * A blob larger than [maxBytes] (0 = no limit) is skipped without being held in memory:
     * [onBlob] gets null and its size.
     */
    fun readBlobs(top: File, blobs: List<String>, maxBytes: Long, onBlob: (index: Int, content: ByteArray?, size: Long) -> Unit) {
        if (blobs.isEmpty()) return
        val stdin = blobs.joinToString("") { "$it\n" }.toByteArray(Charsets.US_ASCII)
        run(top, listOf("cat-file", "--batch"), stdin) { out ->
            val input = BufferedInputStream(out, 64 * 1024)
            for ((n, id) in blobs.withIndex()) {
                val header = readLine(input) ?: throw Failure("git cat-file stopped before blob ${n + 1} of ${blobs.size}")
                val parts = header.split(' ')
                if (parts.size != 3 || parts[0] != id || parts[1] != "blob") {
                    throw Failure("unexpected reply from git cat-file for $id: ${consoleSafe(header.take(120))}")
                }
                val size = parts[2].toLongOrNull()?.takeIf { it >= 0 } ?: throw Failure("bad blob size from git cat-file: ${consoleSafe(parts[2])}")
                // Even with no limit, a blob is read into one array, so it can't exceed what an array holds.
                if ((maxBytes > 0 && size > maxBytes) || size > MAX_IN_MEMORY) {
                    skipFully(input, size)
                    onBlob(n, null, size)
                } else {
                    onBlob(n, readFully(input, size.toInt()), size)
                }
                if (input.read() != '\n'.code) throw Failure("git cat-file output is out of step after blob $id")
            }
        }
    }

    private fun readLine(input: InputStream): String? {
        val buf = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0) return if (buf.size() == 0) null else throw Failure("git cat-file output ended inside a header")
            if (b == '\n'.code) return String(buf.toByteArray(), Charsets.UTF_8)
            buf.write(b)
            if (buf.size() > 512) throw Failure("git cat-file header is too long")
        }
    }

    private fun readFully(input: InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var read = 0
        while (read < n) {
            val r = input.read(out, read, n - read)
            if (r < 0) throw Failure("git cat-file output ended inside a blob")
            read += r
        }
        return out
    }

    private fun skipFully(input: InputStream, n: Long) {
        var left = n
        val buf = ByteArray(64 * 1024)
        while (left > 0) {
            val r = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
            if (r < 0) throw Failure("git cat-file output ended inside a blob")
            left -= r
        }
    }

    /** Runs git and returns its whole stdout. */
    internal fun git(dir: File, args: List<String>): ByteArray {
        var result = ByteArray(0)
        run(dir, args, null) { result = it.readBytes() }
        return result
    }

    /**
     * Runs `git <args>` in [dir], writes [stdin] (if any) from another thread, hands
     * stdout to [read], and checks the exit code. stderr is drained in the background
     * so a chatty git never blocks; its first line goes into the [Failure].
     */
    private fun run(dir: File, args: List<String>, stdin: ByteArray?, read: (InputStream) -> Unit) {
        val process = try {
            ProcessBuilder(listOf("git") + args).directory(dir).start()
        } catch (e: java.io.IOException) {
            throw Failure("could not run git; is it installed and on PATH? (${e.message})")
        }
        val err = ByteArrayOutputStream()
        val errThread = Thread { process.errorStream.use { it.copyTo(err) } }.apply { isDaemon = true; start() }
        val inThread = Thread {
            try {
                process.outputStream.use { if (stdin != null) it.write(stdin) }
            } catch (e: java.io.IOException) {
                // git exited early; its exit code and stderr say why.
            }
        }.apply { isDaemon = true; start() }
        try {
            process.inputStream.use { read(it) }
        } catch (e: Failure) {
            process.destroyForcibly()
            throw e
        }
        if (!process.waitFor(TIMEOUT_MINUTES, TimeUnit.MINUTES)) {
            process.destroyForcibly()
            throw Failure("git ${args.first()} did not finish in $TIMEOUT_MINUTES minutes")
        }
        inThread.join(1000)
        errThread.join(1000)
        if (process.exitValue() != 0) {
            val first = String(err.toByteArray(), Charsets.UTF_8).lineSequence().firstOrNull { it.isNotBlank() }?.trim() ?: "no message"
            throw Failure("git ${args.first()} failed (exit ${process.exitValue()}): ${consoleSafe(first.take(300))}")
        }
    }
}
