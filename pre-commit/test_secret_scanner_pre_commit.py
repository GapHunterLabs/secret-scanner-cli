"""Tests of the pre-commit launcher. Run: python -m unittest discover -s pre-commit"""

import hashlib
import io
import os
import subprocess
import tempfile
import unittest
import urllib.error
from unittest import mock

import secret_scanner_pre_commit as launcher

GOOD = b"the release jar"
GOOD_SHA = hashlib.sha256(GOOD).hexdigest()


class Done:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class LauncherTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.cache = os.path.join(self.dir, "cache")
        patches = [
            mock.patch.object(launcher, "JAR_SHA256", GOOD_SHA),
            mock.patch.object(launcher, "cache_dir", lambda: self.cache),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def file(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def fetch_writing(self, data, calls):
        def fetch(url, dest):
            calls.append(url)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(data)
        return fetch

    def cached(self):
        return os.path.join(self.cache, launcher.JAR_NAME)

    # --- SECRET_SCANNER_CLI_JAR ---

    def test_a_local_jar_with_the_pinned_hash_is_used_without_network(self):
        jar = self.file("local.jar", GOOD)
        calls = []
        self.assertEqual(jar, launcher.jar_path({launcher.JAR_ENV: jar}, self.fetch_writing(GOOD, calls)))
        self.assertEqual([], calls)

    def test_a_local_jar_with_another_hash_is_refused_and_its_path_is_not_echoed(self):
        jar = self.file("secret-path-name.jar", GOOD + b"x")
        with self.assertRaises(launcher.LauncherError) as e:
            launcher.jar_path({launcher.JAR_ENV: jar}, self.fetch_writing(GOOD, []))
        self.assertIn("SHA-256 differs", str(e.exception))
        self.assertNotIn("secret-path-name", str(e.exception))

    def test_a_local_jar_that_is_missing_or_a_directory_is_refused(self):
        for value in (os.path.join(self.dir, "nope.jar"), self.dir):
            with self.assertRaises(launcher.LauncherError):
                launcher.jar_path({launcher.JAR_ENV: value}, self.fetch_writing(GOOD, []))

    def test_a_blank_variable_counts_as_unset(self):
        calls = []
        self.assertEqual(self.cached(), launcher.jar_path({launcher.JAR_ENV: "   "}, self.fetch_writing(GOOD, calls)))
        self.assertEqual([launcher.JAR_URL], calls)

    # --- cache and download ---

    def test_the_first_run_downloads_and_the_next_one_reuses_the_copy(self):
        calls = []
        fetch = self.fetch_writing(GOOD, calls)
        self.assertEqual(self.cached(), launcher.jar_path({}, fetch))
        self.assertEqual(self.cached(), launcher.jar_path({}, fetch))
        self.assertEqual(1, len(calls))

    def test_a_damaged_cached_copy_is_fetched_again(self):
        os.makedirs(self.cache)
        self.file(os.path.join("cache", launcher.JAR_NAME), b"tampered")
        calls = []
        self.assertEqual(self.cached(), launcher.jar_path({}, self.fetch_writing(GOOD, calls)))
        self.assertEqual(1, len(calls))
        self.assertEqual(GOOD_SHA, launcher.sha256_of(self.cached()))

    def test_a_download_that_does_not_match_is_refused_and_removed(self):
        with self.assertRaises(launcher.LauncherError) as e:
            launcher.jar_path({}, self.fetch_writing(b"something else", []))
        self.assertIn("does not match", str(e.exception))
        self.assertFalse(os.path.exists(self.cached()))

    def test_the_url_is_the_release_of_this_version(self):
        self.assertEqual(
            "https://github.com/GapHunterLabs/secret-scanner-cli/releases/download/v%s/secret-scanner-cli-%s.jar"
            % (launcher.VERSION, launcher.VERSION),
            launcher.JAR_URL,
        )

    def test_download_writes_the_body_and_leaves_no_temporary_file(self):
        with mock.patch("urllib.request.urlopen", return_value=io.BytesIO(GOOD)):
            launcher.download(launcher.JAR_URL, self.cached())
        self.assertEqual(GOOD_SHA, launcher.sha256_of(self.cached()))
        self.assertEqual([launcher.JAR_NAME], os.listdir(self.cache))

    def test_download_stops_past_the_size_limit_and_writes_nothing(self):
        with mock.patch.object(launcher, "MAX_DOWNLOAD_BYTES", 10), \
                mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b"x" * 11)):
            with self.assertRaises(launcher.LauncherError) as e:
                launcher.download(launcher.JAR_URL, self.cached())
        self.assertIn("larger than", str(e.exception))
        self.assertEqual([], os.listdir(self.cache))

    def test_download_at_the_size_limit_is_kept(self):
        with mock.patch.object(launcher, "MAX_DOWNLOAD_BYTES", 10), \
                mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b"x" * 10)):
            launcher.download(launcher.JAR_URL, self.cached())
        self.assertEqual(10, os.path.getsize(self.cached()))

    def test_a_network_error_names_the_offline_way_and_writes_nothing(self):
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("no route")):
            with self.assertRaises(launcher.LauncherError) as e:
                launcher.download(launcher.JAR_URL, self.cached())
        self.assertIn(launcher.JAR_ENV, str(e.exception))
        self.assertEqual([], os.listdir(self.cache))

    # --- Java ---

    def test_java_major_versions(self):
        cases = {
            'openjdk version "21.0.11" 2026-04-21 LTS': 21,
            'java version "1.8.0_392"': 8,
            'openjdk version "17" 2021-09-14': 17,
            'openjdk version "25-ea" 2025-09-16': 25,
            'openjdk version "20.0.2"': 20,
            "": None,
            "no version here": None,
        }
        for text, major in cases.items():
            self.assertEqual(major, launcher.java_major(text), text)

    def run_java(self, version_text):
        return lambda cmd, **kw: Done(0, "", version_text)

    def test_java_at_the_minimum_is_accepted_and_one_below_is_refused(self):
        with mock.patch("shutil.which", return_value="/usr/bin/java"):
            self.assertEqual("/usr/bin/java", launcher.find_java({}, self.run_java('openjdk version "21.0.1"')))
            with self.assertRaises(launcher.LauncherError) as e:
                launcher.find_java({}, self.run_java('openjdk version "20.0.2"'))
        self.assertIn("Java 21 or newer", str(e.exception))

    def test_no_java_at_all_is_a_clear_error(self):
        with mock.patch("shutil.which", return_value=None):
            with self.assertRaises(launcher.LauncherError) as e:
                launcher.find_java({}, self.run_java(""))
        self.assertIn("none was found", str(e.exception))

    def test_unreadable_or_failing_java_version_is_an_error(self):
        with mock.patch("shutil.which", return_value="/usr/bin/java"):
            with self.assertRaises(launcher.LauncherError):
                launcher.find_java({}, self.run_java("garbage"))

            def boom(cmd, **kw):
                raise OSError("exec format error")
            with self.assertRaises(launcher.LauncherError):
                launcher.find_java({}, boom)

    def test_java_home_comes_before_path(self):
        home = os.path.join(self.dir, "jdk")
        os.makedirs(os.path.join(home, "bin"))
        java = self.file(os.path.join("jdk", "bin", "java"), b"")
        with mock.patch("shutil.which", return_value="/usr/bin/java"):
            self.assertEqual(java, launcher.find_java({"JAVA_HOME": home}, self.run_java('version "21"')))
            # A JAVA_HOME without bin/java falls back to PATH.
            self.assertEqual("/usr/bin/java", launcher.find_java({"JAVA_HOME": self.dir}, self.run_java('version "21"')))

    # --- main ---

    def test_main_runs_staged_with_the_pinned_hash_and_passes_args_and_exit_code(self):
        jar = self.file("local.jar", GOOD)
        seen = []

        def run(cmd, **kw):
            seen.append(cmd)
            return Done(0, "", 'version "21.0.2"') if cmd[-1] == "-version" else Done(1)
        with mock.patch("shutil.which", return_value="java"):
            code = launcher.main(["--fail-on", "medium", "--lang", "es"], {launcher.JAR_ENV: jar}, run)
        self.assertEqual(1, code)
        self.assertEqual(["java", "-jar", jar, "--staged", "--expect-sha256", GOOD_SHA, "--fail-on", "medium", "--lang", "es"], seen[-1])

    def test_main_returns_2_with_a_prefixed_message_when_it_cannot_run(self):
        err = io.StringIO()
        with mock.patch("shutil.which", return_value=None), mock.patch("sys.stderr", err):
            self.assertEqual(2, launcher.main([], {}, self.run_java("")))
        self.assertTrue(err.getvalue().startswith(launcher.PREFIX))

    def test_main_does_not_run_a_jar_that_does_not_match(self):
        jar = self.file("local.jar", b"other")
        seen = []

        def run(cmd, **kw):
            seen.append(cmd)
            return Done(0, "", 'version "21"')
        with mock.patch("shutil.which", return_value="java"), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(2, launcher.main([], {launcher.JAR_ENV: jar}, run))
        self.assertEqual([["java", "-version"]], seen)


if __name__ == "__main__":
    unittest.main()
