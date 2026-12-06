# Privacy Policy: secret-scanner-cli

**Effective date:** 2026-09-06
**Updated:** 2026-12-06 (the pre-commit framework hook's one download, below)

secret-scanner-cli is a Gap Hunter Labs command-line tool. This policy
is short because the tool's design makes it short: there is nothing to
disclose beyond what's below.

## What this tool collects

**Nothing.** secret-scanner-cli does not collect, store, transmit, or
sell any data: no source code, no file contents, no usage analytics,
no telemetry, no crash reports, no personally identifiable information.

## What it reads

It reads the text files under whatever path you point it at (default:
the current directory), to look for hardcoded secrets. That's the
tool's whole job. Nothing is read that you didn't ask it to scan, and
nothing read is written anywhere except the report you asked for
(stdout, or the file passed to `--out`).

## Network access

**None.** secret-scanner-cli makes zero network calls during normal
operation. Every check runs entirely in-process, against files already
on disk. Nothing you scan is ever sent anywhere.

When run as the GitHub Action in this repository, the surrounding CI
job does its own network activity (checking out your repo, downloading
the JDK, optionally uploading the SARIF report to GitHub Code Scanning
if `upload-sarif: true`). That's GitHub Actions infrastructure and the
`upload-sarif` step you opted into, not this tool phoning home.

The hook for the pre-commit framework (`.pre-commit-hooks.yaml`) makes one
network call: the first time it runs, it downloads the release jar of its
version from this repository's GitHub Releases
(`https://github.com/GapHunterLabs/secret-scanner-cli/releases/download/...`).
The request sends nothing about you or your code; it is a plain download,
and GitHub sees it as it sees any download. The jar is checked against its
recorded SHA-256 and kept, so later commits make no network call. Setting
`SECRET_SCANNER_CLI_JAR` to a jar you downloaded yourself skips that call.

## Third parties

None inside the tool itself. The optional `upload-sarif` step in
`action.yml` uses `github/codeql-action/upload-sarif`, GitHub's own
first-party action. Disable it (`upload-sarif: false`) if you don't
want that upload to happen.

## Changes to this policy

If this ever changes, this file will be updated and the change will be
noted in the project's release notes.

## Contact

Questions about this policy: **contact@gaphunterlabs.com**
