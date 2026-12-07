"""Launcher for the pre-commit framework (https://pre-commit.com).

pre-commit installs this hook as a small Python package. The launcher gets the
release jar of VERSION, checks it against JAR_SHA256 before every run, and runs
`java -jar <jar> --staged --expect-sha256 <hash>` with the hook's `args:`.

- The jar is downloaded once from the GitHub release of VERSION and kept inside
  the environment pre-commit made for this hook (`pre-commit clean` removes it).
- SECRET_SCANNER_CLI_JAR can name a local copy instead (no network: an offline
  machine, a mirror). It is held to the same SHA-256.
- A jar that does not match is never run: a bad cached copy is fetched again
  once, a bad download or a bad SECRET_SCANNER_CLI_JAR stops the commit (exit 2).

VERSION and JAR_SHA256 are kept equal to the build version and to
checksums/secret-scanner-cli-<VERSION>.jar.sha256 by a test.
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

VERSION = "0.4.4"
JAR_SHA256 = "90fb83149cffba0a93584b939a3f6cc61dd2a2f1551c8920443b8500eaf510ef"

JAR_NAME = "secret-scanner-cli-%s.jar" % VERSION
JAR_URL = "https://github.com/GapHunterLabs/secret-scanner-cli/releases/download/v%s/%s" % (VERSION, JAR_NAME)
JAR_ENV = "SECRET_SCANNER_CLI_JAR"
MIN_JAVA = 21
# The jar is about 2 MB; a response far larger than that is not it, and is not written to disk.
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 60

PREFIX = "secret-scanner-cli (pre-commit): "


class LauncherError(Exception):
    """Something that keeps the scan from running. Exit 2, as the tool itself uses."""


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def cache_dir():
    """Inside the environment pre-commit created for this hook, so it goes away with it."""
    return os.path.join(sys.prefix, "secret-scanner-cli")


def download(url, dest):
    """Writes [url] to [dest] through a temporary file in the same directory; never more than MAX_DOWNLOAD_BYTES."""
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".download-", dir=os.path.dirname(dest))
    try:
        with os.fdopen(fd, "wb") as out:
            with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
                total = 0
                for block in iter(lambda: response.read(1 << 16), b""):
                    total += len(block)
                    if total > MAX_DOWNLOAD_BYTES:
                        raise LauncherError("the download of %s is larger than %d MB; it is not the release jar" % (JAR_NAME, MAX_DOWNLOAD_BYTES >> 20))
                    out.write(block)
        os.replace(tmp, dest)
    except (urllib.error.URLError, OSError) as e:
        raise LauncherError(
            "could not download %s (%s). With no network, download it elsewhere and set %s to its path."
            % (JAR_NAME, getattr(e, "reason", e), JAR_ENV)
        )
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def jar_path(env=None, fetch=download):
    """The path of a jar whose SHA-256 is JAR_SHA256, downloading it when needed."""
    env = os.environ if env is None else env
    local = env.get(JAR_ENV, "").strip()
    if local:
        if not os.path.isfile(local):
            raise LauncherError("%s does not name a file" % JAR_ENV)
        if sha256_of(local) != JAR_SHA256:
            raise LauncherError("the jar in %s is not the %s release jar (SHA-256 differs); refusing to run it" % (JAR_ENV, VERSION))
        return local
    cached = os.path.join(cache_dir(), JAR_NAME)
    if os.path.isfile(cached):
        if sha256_of(cached) == JAR_SHA256:
            return cached
        os.remove(cached)  # damaged or replaced: fetched again once below
    fetch(JAR_URL, cached)
    if sha256_of(cached) != JAR_SHA256:
        os.remove(cached)
        raise LauncherError("the downloaded %s does not match its SHA-256; refusing to run it" % JAR_NAME)
    return cached


_JAVA_VERSION = re.compile(r'version "(\d+)(?:\.(\d+))?')


def java_major(version_output):
    """The major version in `java -version` output: `"21.0.2"` is 21, `"1.8.0_392"` is 8. None if there is none."""
    m = _JAVA_VERSION.search(version_output)
    if not m:
        return None
    major = int(m.group(1))
    if major == 1 and m.group(2):
        major = int(m.group(2))
    return major


def find_java(env=None, run=subprocess.run):
    env = os.environ if env is None else env
    java_home = env.get("JAVA_HOME", "").strip()
    java = None
    if java_home:
        for name in ("java.exe", "java"):
            candidate = os.path.join(java_home, "bin", name)
            if os.path.isfile(candidate):
                java = candidate
                break
    java = java or shutil.which("java")
    if not java:
        raise LauncherError("Java %d or newer is needed and none was found (PATH or JAVA_HOME)" % MIN_JAVA)
    try:
        out = run([java, "-version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise LauncherError("could not run %s -version: %s" % (java, e))
    major = java_major((out.stderr or "") + (out.stdout or ""))
    if major is None:
        raise LauncherError("could not read the version of %s" % java)
    if major < MIN_JAVA:
        raise LauncherError("Java %d or newer is needed; %s is Java %d" % (MIN_JAVA, java, major))
    return java


def command(java, jar, args):
    return [java, "-jar", jar, "--staged", "--expect-sha256", JAR_SHA256] + list(args)


def main(argv=None, env=None, run=subprocess.run, fetch=download):
    args = sys.argv[1:] if argv is None else argv
    try:
        java = find_java(env, run)
        jar = jar_path(env, fetch)
    except LauncherError as e:
        sys.stderr.write(PREFIX + str(e) + "\n")
        return 2
    return run(command(java, jar, args)).returncode


if __name__ == "__main__":
    sys.exit(main())
