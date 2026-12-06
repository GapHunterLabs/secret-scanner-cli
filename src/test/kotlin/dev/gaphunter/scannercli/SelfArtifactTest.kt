package dev.gaphunter.scannercli

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import java.io.File
import java.security.MessageDigest
import kotlin.io.path.createTempDirectory

/**
 * Which file --self-sha256 and --expect-sha256 hash: the jar on a JVM, the
 * executable in a native image, and nothing else in either mode.
 */
class SelfArtifactTest {

    private lateinit var wd: File

    @Before
    fun setUp() {
        wd = createTempDirectory(prefix = "self-artifact-").toFile().canonicalFile
    }

    @After
    fun tearDown() {
        wd.deleteRecursively()
    }

    private fun file(name: String, bytes: ByteArray = "abc".toByteArray()) = File(wd, name).also { it.writeBytes(bytes) }

    private fun reference(bytes: ByteArray) =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private val noExecutable: () -> String? = { error("the JVM mode must not ask for the process executable") }
    private val noCodeSource: () -> File? = { error("the native mode must not ask for the code source") }

    // ---- JVM mode ----

    @Test
    fun onAJvmTheJarIsTheArtifact() {
        val jar = file("secret-scanner-cli-0.4.2.jar")
        val a = locateSelfArtifact(nativeImage = false, executable = noExecutable, codeSource = { jar })!!
        assertEquals(SelfArtifact.Kind.JAR, a.kind)
        assertEquals(jar, a.file)
        assertEquals(ABC_SHA256, sha256Of(a.file))
    }

    @Test
    fun onAJvmTheProcessExecutableIsNeverHashed() {
        // On a JVM the process executable is `java`: hashing it would let any jar pass a check pinned to the JDK.
        val java = file("java.exe")
        assertNull(locateSelfArtifact(nativeImage = false, executable = { java.path }, codeSource = { wd }))
        assertNull(locateSelfArtifact(nativeImage = false, executable = { java.path }, codeSource = { null }))
    }

    @Test
    fun onAJvmAnythingButAJarFileIsNoArtifact() {
        assertNull("class directory (tests, IDE)", locateSelfArtifact(false, noExecutable) { wd })
        assertNull("not a .jar name", locateSelfArtifact(false, noExecutable) { file("classes.zip") })
        assertNull("no extension", locateSelfArtifact(false, noExecutable) { file("secret-scanner-cli") })
        assertNull("missing file", locateSelfArtifact(false, noExecutable) { File(wd, "gone.jar") })
        assertNull("directory named like a jar", locateSelfArtifact(false, noExecutable) { File(wd, "dir.jar").also { it.mkdir() } })
        assertNull("null code source", locateSelfArtifact(false, noExecutable) { null })
        assertNull("code source throws", locateSelfArtifact(false, noExecutable) { throw SecurityException("no code source") })
    }

    // ---- native mode ----

    @Test
    fun inANativeImageTheExecutableIsTheArtifact() {
        val exe = file("secret-scanner.exe")
        val a = locateSelfArtifact(nativeImage = true, executable = { exe.path }, codeSource = noCodeSource)!!
        assertEquals(SelfArtifact.Kind.NATIVE, a.kind)
        assertEquals(exe, a.file)
        assertEquals(ABC_SHA256, sha256Of(a.file))
    }

    @Test
    fun inANativeImageAJarIsNeverAFallback() {
        // A code source pointing at a real jar must not stand in for a binary that cannot find itself.
        val jar = file("secret-scanner-cli-0.4.2.jar")
        assertNull(locateSelfArtifact(nativeImage = true, executable = { null }, codeSource = { jar }))
        assertNull(locateSelfArtifact(nativeImage = true, executable = { File(wd, "gone").path }, codeSource = { jar }))
    }

    @Test
    fun inANativeImageAnUnusableExecutablePathIsNoArtifact() {
        assertNull("null", locateSelfArtifact(true, { null }, noCodeSource))
        assertNull("empty", locateSelfArtifact(true, { "" }, noCodeSource))
        assertNull("blank", locateSelfArtifact(true, { "   " }, noCodeSource))
        assertNull("missing", locateSelfArtifact(true, { File(wd, "gone.exe").path }, noCodeSource))
        assertNull("directory", locateSelfArtifact(true, { wd.path }, noCodeSource))
        assertNull("throws", locateSelfArtifact(true, { throw UnsupportedOperationException("no process info") }, noCodeSource))
    }

    @Test
    fun theTestsThemselvesRunOnAJvm() {
        assertFalse(isNativeImage())
        assertNull("tests run from class directories", locateSelfArtifact())
    }

    // ---- hashing, around the 64 KB read buffer ----

    @Test
    fun hashMatchesAReferenceDigestAtTheBufferBoundaries() {
        for (size in listOf(0, 1, 64 * 1024 - 1, 64 * 1024, 64 * 1024 + 1, 3 * 64 * 1024 + 7)) {
            val bytes = ByteArray(size) { (it * 31 + 7).toByte() }
            assertEquals("size $size", reference(bytes), sha256Of(file("blob-$size.bin", bytes)))
        }
        assertEquals("empty file", EMPTY_SHA256, sha256Of(file("empty.bin", ByteArray(0))))
    }

    private companion object {
        // FIPS 180-2 test vectors, independent of MessageDigest.
        const val ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        const val EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
}
