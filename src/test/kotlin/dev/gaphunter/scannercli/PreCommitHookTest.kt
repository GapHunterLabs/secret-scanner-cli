package dev.gaphunter.scannercli

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The pre-commit framework hook (.pre-commit-hooks.yaml + pre-commit/secret_scanner_pre_commit.py) stays in step
 * with the build: the launcher runs the release jar of its VERSION only when it has JAR_SHA256, so both have to be
 * this build's version and the checksum recorded for it. The release that bumps the version updates the launcher in
 * the same commit as the checksum. The launcher's own behavior is tested in Python (pre-commit/test_*.py).
 */
class PreCommitHookTest {

    private val project = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "action.yml").isFile }
    private val launcher = File(project, "pre-commit/secret_scanner_pre_commit.py").readText()
    private val manifest = File(project, ".pre-commit-hooks.yaml").readText()
    private val pyproject = File(project, "pyproject.toml").readText()

    private fun constant(name: String): String =
        Regex("""(?m)^$name = "([^"]*)"$""").find(launcher)?.groupValues?.get(1) ?: error("$name not found in the launcher")

    @Test
    fun theLauncherPinsThisBuildsVersionAndItsChecksum() {
        assertEquals(VERSION, constant("VERSION"))
        val sum = File(project, "checksums/secret-scanner-cli-$VERSION.jar.sha256")
        assertTrue("checksums/ has no file for $VERSION; the release commit adds it and updates the launcher", sum.isFile)
        val recorded = sum.readText().trim().split(Regex("""\s+"""))
        assertEquals("secret-scanner-cli-$VERSION.jar", recorded[1].removePrefix("*"))
        assertEquals(recorded[0], constant("JAR_SHA256"))
        assertTrue(Regex("^[0-9a-f]{64}$").matches(constant("JAR_SHA256")))
    }

    @Test
    fun theHookRunsTheLauncherOnTheStagedContentOnly() {
        val entry = Regex("""(?m)^\s+entry:\s*(\S+)\s*$""").find(manifest)!!.groupValues[1]
        assertTrue("pyproject must define the console script the hook runs", pyproject.contains("$entry = \"secret_scanner_pre_commit:main\""))
        for (line in listOf("language: python", "pass_filenames: false", "always_run: true", "require_serial: true", "verbose: true")) {
            assertTrue("the hook needs `$line`", Regex("""(?m)^\s+${Regex.escape(line)}\s*$""").containsMatchIn(manifest))
        }
        assertTrue(Regex("""(?m)^- id: secret-scanner-cli$""").containsMatchIn(manifest))
        // The launcher adds --staged itself; the manifest must not pass paths or a second --staged.
        assertFalse(manifest.contains("--staged"))
        assertFalse(Regex("""(?m)^\s+args:""").containsMatchIn(manifest))
    }

    @Test
    fun theLauncherOnlyDownloadsOverHttpsFromThisRepositorysReleases() {
        val urls = Regex("""https?://[^"\s]+""").findAll(launcher).map { it.value }.toList()
        assertTrue(urls.isNotEmpty())
        for (url in urls.filter { "releases" in it }) {
            assertTrue(url, url.startsWith("https://github.com/GapHunterLabs/secret-scanner-cli/releases/download/"))
        }
        assertFalse("no plain http", urls.any { it.startsWith("http://") })
        assertTrue(launcher.contains("\"--staged\", \"--expect-sha256\", JAR_SHA256"))
    }
}
