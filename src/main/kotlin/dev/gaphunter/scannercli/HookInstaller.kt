package dev.gaphunter.scannercli

import java.io.File

/**
 * Writes and removes the pre-commit hook. It only ever writes or deletes a hook
 * it wrote itself (recognized by [MARKER]); someone else's hook is left as it is
 * and the user gets the line to add to it.
 */
internal object HookInstaller {

    const val MARKER = "# secret-scanner-cli pre-commit hook"

    sealed class Result {
        data class Installed(val file: File, val replaced: Boolean) : Result()
        data class Removed(val file: File) : Result()
        data class NothingToRemove(val file: File) : Result()
        /** The file exists and is not ours, or the hooks directory belongs to a hook manager. */
        data class Refused(val file: File, val reason: String) : Result()
    }

    private val IS_WINDOWS = System.getProperty("os.name").lowercase().startsWith("windows")

    /**
     * A POSIX shell word: single-quoted, with `'` written as `'\''`. On Windows, backslashes become `/`
     * (the sh that Git for Windows runs hooks with reads `C:/...`); elsewhere a backslash is kept, since
     * it can be part of a file name.
     */
    internal fun shellQuote(word: String, windows: Boolean = IS_WINDOWS): String =
        "'" + (if (windows) word.replace('\\', '/') else word).replace("'", "'\\''") + "'"

    /** The hook script that runs [command]. Exit 2 (the tool could not run) gets a line on how to repair the hook. */
    internal fun script(command: List<String>, windows: Boolean = IS_WINDOWS): String {
        require(command.isNotEmpty()) { "the hook needs a command" }
        val line = command.joinToString(" ") { shellQuote(it, windows) }
        return """
            |#!/bin/sh
            |$MARKER
            |# Installed by `secret-scanner-cli --install-hook`; `secret-scanner-cli --uninstall-hook` removes it.
            |# Scans what is staged for this commit and stops the commit when it finds a secret.
            |$line
            |status=${'$'}?
            |if [ "${'$'}status" -eq 2 ]; then
            |  echo "secret-scanner-cli: the pre-commit hook could not run (see above). If the tool moved or was updated, run --install-hook again." >&2
            |fi
            |exit "${'$'}status"
            |""".trimMargin()
    }

    /** True when [hooksDir] is managed by a hook manager (husky), whose own files must not be edited. */
    internal fun isManaged(hooksDir: File): Boolean =
        generateSequence(hooksDir.absoluteFile) { it.parentFile }.any { it.name == ".husky" }

    fun install(hooksDir: File, command: List<String>, windows: Boolean = IS_WINDOWS): Result {
        val hook = File(hooksDir, "pre-commit")
        if (isManaged(hooksDir)) {
            return Result.Refused(hook, "this repository's hooks are managed by husky; add the command to .husky/pre-commit instead")
        }
        val replaced = hook.exists()
        if (replaced) {
            if (!hook.isFile) return Result.Refused(hook, "it exists and is not a regular file")
            if (!isOurs(hook)) return Result.Refused(hook, "a pre-commit hook is already there and was not written by secret-scanner-cli")
        }
        if (!hooksDir.isDirectory && !hooksDir.mkdirs()) return Result.Refused(hook, "the hooks directory could not be created")
        hook.writeText(script(command, windows))
        hook.setExecutable(true, false)
        return Result.Installed(hook, replaced)
    }

    fun uninstall(hooksDir: File): Result {
        val hook = File(hooksDir, "pre-commit")
        if (!hook.exists()) return Result.NothingToRemove(hook)
        if (!hook.isFile || !isOurs(hook)) return Result.Refused(hook, "the pre-commit hook there was not written by secret-scanner-cli")
        if (!hook.delete()) return Result.Refused(hook, "it could not be deleted")
        return Result.Removed(hook)
    }

    /** Ours when the marker is one of the first lines; a larger file is not ours (the script is a few hundred bytes). */
    private fun isOurs(hook: File): Boolean =
        hook.length() < 64 * 1024 && hook.readLines().take(3).any { it.trim() == MARKER }
}
