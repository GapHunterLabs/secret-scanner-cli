plugins {
    id("org.jetbrains.kotlin.jvm")
    id("com.gradleup.shadow")
}

group = "dev.gaphunter.scannercli"
version = "0.5.0"

repositories {
    mavenCentral()
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}

tasks.test {
    useJUnit()
    // The stress suite (StressTest) runs only with `./gradlew test -Pstress`; without this line the
    // property never reached the tests and every stress test was skipped while the run stayed green.
    systemProperty("scanner.stress", project.hasProperty("stress").toString())
    // A fixed heap so the stress numbers (time and peak memory) compare between machines and runs.
    maxHeapSize = "512m"
    // Some tests read these files; declared as inputs so a change to them reruns the tests instead of
    // leaving an up-to-date result from before the change.
    inputs.files("action.yml", "README.md", "CHANGELOG.md", ".pre-commit-hooks.yaml", "pyproject.toml")
    inputs.dir("pre-commit")
    inputs.dir(".github")
    inputs.dir("checksums")
}

// Deliberately NOT applying the `application` plugin: this project only
// needs a runnable fat jar (`java -jar ...`), not `application`'s
// run/installDist/distZip tasks. Applying `application` alongside
// `com.gradleup.shadow` 8.3.5 on this Gradle version (9.5.0) crashes
// configuring the plugin's own generated `startShadowScripts`/
// `shadowDistTar` tasks ("You can't map a property that does not exist:
// propertyName=mainClassName") -- a real compatibility bug between the
// two plugins' application-integration path, not something fixable from
// this project's build file. The shadowJar sets Main-Class directly on
// its own manifest below, sidestepping that whole integration surface.
//
// The default `jar` task is disabled on purpose. With shadowJar's
// archiveClassifier set to "" (for a clean `secret-scanner-cli-0.2.0.jar`
// name), the thin `jar` task would otherwise write to that SAME path --
// whichever task ran last would win, and when the thin jar won the
// result was a stdlib-less jar that died at runtime with
// NoClassDefFoundError (kotlin/KotlinNothingValueException). This
// project ships only the fat jar, so there is no reason to produce the
// thin one at all; disabling it removes the output collision entirely.
tasks.jar {
    enabled = false
}

// A single, dependency-free fat jar is the whole point of this CLI: a
// GitHub Action step or a local `java -jar` invocation needs one file,
// no classpath assembly. shadowJar with no shaded dependencies (none
// exist here beyond the Kotlin stdlib) still bundles the stdlib itself,
// so the output jar runs on a bare JRE with no other setup.
tasks.shadowJar {
    archiveBaseName.set("secret-scanner-cli")
    archiveClassifier.set("")
    archiveVersion.set(project.version.toString())
    manifest {
        attributes("Main-Class" to "dev.gaphunter.scannercli.MainKt")
    }
}

tasks.build {
    dependsOn(tasks.shadowJar)
}
