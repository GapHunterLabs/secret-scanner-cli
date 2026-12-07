package dev.gaphunter.scannercli

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * When a real console gets UTF-8 instead of the JVM's conversion. What a person sees in each console is checked by
 * `.github/scripts/windows-console-e2e.ps1`, which reads the screen of real cmd, PowerShell and Git Bash windows.
 */
class ConsoleEncodingTest {

    @Test
    fun aProcessGitStartedOnWindowsWritesUtf8() {
        assertTrue(consoleIsUtf8(windows = true, gitExecPath = "C:/Program Files/Git/mingw64/libexec/git-core"))
        assertTrue("any value counts", consoleIsUtf8(windows = true, gitExecPath = "x"))
    }

    @Test
    fun withoutGitTheConsoleKeepsTheJvmConversion() {
        assertFalse(consoleIsUtf8(windows = true, gitExecPath = null))
        assertFalse("empty", consoleIsUtf8(windows = true, gitExecPath = ""))
        assertFalse("blank", consoleIsUtf8(windows = true, gitExecPath = "  "))
    }

    @Test
    fun otherSystemsAreNeverSwitched() {
        // Git sets GIT_EXEC_PATH for hooks on every system; only Windows consoles have the code page split.
        assertFalse(consoleIsUtf8(windows = false, gitExecPath = "/usr/lib/git-core"))
        assertFalse(consoleIsUtf8(windows = false, gitExecPath = null))
    }

    @Test
    fun theDefaultsReadThisProcess() {
        val windows = System.getProperty("os.name").lowercase().startsWith("windows")
        val git = !System.getenv("GIT_EXEC_PATH").isNullOrBlank()
        assertTrue(consoleIsUtf8() == (windows && git))
    }
}
