# Testing secret-scanner-cli

I keep three kinds of tests in `src/test/kotlin`. The normal and negative
suites run on every `./gradlew test` and in CI. The stress suite is heavy, so
it runs only when I ask for it.

## Normal and negative suites (every build)

```bash
./gradlew test
```

| Test class | What it covers |
| --- | --- |
| `ScannerTest` | The original happy paths: one finding per detector family, skipped directories and extensions, line numbers. |
| `OutputFormatTest` | Text and SARIF rendering of a single finding. |
| `BannerTest` | When the startup banner shows and when it stays hidden. |
| `DetectorBoundaryTest` | Every detector at its boundary: the shortest value that matches, one character shorter (no match), a wrong prefix, wrong case, a value inside a comment, values masked with `*` or `X` (ignored since 0.3.0; one real character in ten is reported again). Proves that no output format ever contains a complete secret, and that descriptions carry no part of it. CRLF, LF and CR line endings give the same lines and columns. |
| `ScannerNegativeTest` | Empty directory, empty file, a single file as the root (scanned whatever its extension, reported by its own name), a root named like a skipped directory (`build`, `vendor`, ...), binary content behind a text extension (skipped and listed), malformed UTF-8, UTF-16 without a byte-order mark (read since 0.3.0), a locked file on Windows (skipped), directory link loops and two links to one directory (each real directory is entered once), and the ReDoS regressions. |
| `SarifNegativeTest` | SARIF stays valid JSON with every control character in a file name or message, file names become valid URI references (spaces, `#`, `%`, `?`, `:`, non-ASCII), every rule id has its own description, and `--out` problems are found before the scan. |
| `CliNegativeTest` | The whole command line in-process: every format with every exit code (0, 1, 2), `--no-fail`, unknown flags, a flag missing its value, an invalid `--format`, a flag given twice, every conflicting pair, out-of-range numbers, `--out` followed by a flag, `--banner` with `--no-banner`, `--out` to a missing directory, to a directory and to a read-only file, `--out` inside the scanned tree (the report never produces findings of its own), `--version` and `--help`. One test starts a real child JVM to check the process exit status. |
| `KeyNameTest` | Key names in every convention split into the same words; environment and numbering suffixes (`API_KEY_1`, `DB_PASSWORD_PROD`, `AUTH_TOKEN_V2`, `apiKeyProd`) are dropped before the noun is checked; keys about a credential (`token_url`, `TOKEN_URL_PROD`, `cache_key`) stay unreported; a bare suffix is never stripped to nothing. |
| `FormatsAndReadingTest` | The ten 0.3.0 formats at their shortest length and one character less, PEM and PGP headers, severity per rule, disabled rules, placeholders and empty URL parameters, a UTF-8 byte-order mark on line 1, UTF-16 with a mark in both byte orders, Latin-1 and Windows-1252 columns, a truncated UTF-8 file, exact columns for a format in the middle of a line, after an emoji or a tab, on a 200,000-character line and when the value appears earlier on the line, the size limit (below, at and above it, and 0), a NUL after the first 8 KB, empty files, and the test-or-example tag. |
| `CliFeaturesTest` | JSON output, empty and clean folders in every format with no warnings, `--fail-on` at every level, the summary and `--quiet`, consolidated notices and `--verbose`, the configuration file (and every way it can be wrong), `.scannerignore` and `--exclude`, several paths and a file reached twice, clean SARIF paths with `./`, `\`, `..` and a single file, two roots outside the working directory, `--max-findings`, the mask and `--reveal`, `--dry-run`, self-verification, `--out` checks (reserved names, invalid characters, the write probe), SARIF metadata and fingerprints that survive a line move, console escaping, and static checks of `action.yml` and the CI workflow (no `${{ }}` inside a script, every third-party action pinned by SHA, least-privilege permissions, `::stop-commands::`), and of the pull request comment step (it runs after a failed scan, every exit passes, no `set -e` or `set -x`, the token comes from `env` and reaches `curl` on its standard input only). |
| `NoiseAndDotenvTest` | A folder scan reads dotenv variants (`.env.local`, `.env.production`, `docker.env.prod`, `.env.bak`, `.envrc`), and only exact formats in templates (`.env.example`); names that only look like dotenv stay unread, and so do variants in skipped or excluded folders; a binary variant is skipped and listed; `--dry-run` lists them. The name + entropy guess skips code that reads a variable (`ENV['X']`, `os.environ["X"]`, `getenv("X")`, `process.env.X`), schema pointers and other references, and values spelled out in short words; near misses of each shape are still checked, password words are not markers, a part at 10 characters counts as spelled out and at 11 does not, and the structured shapes stop at 512 characters (1 MB values return without a stack overflow). |
| `PreCommitHookTest` | The pre-commit framework hook stays in step with the build: the launcher's `VERSION` is the build version and its `JAR_SHA256` is the checksum recorded for that version (the release commit that adds the checksum updates the launcher too); the manifest runs the launcher's console script with `pass_filenames: false`, `always_run`, `require_serial` and `verbose`, passes no `args` or `--staged` of its own; the launcher downloads only over HTTPS from this repository's releases. |
| `ExplainHintTest` | The `--explain` step of the commit message names a command that runs this same tool: `java -jar` and the jar when this JVM's `java` is on `PATH`, else this JVM's full path (an empty `PATH`, empty entries, another JVM); a relative `PATH` entry never counts; `PATH` entries compared normalized, and without case only on Windows; a blank `java.home` never matches; a native executable is its path; without an artifact, the generic name; on Windows every path uses `/`; a space, a quote and each character a shell reads (`$ ; & ( ) * ~ # % ! \|`, a backslash on POSIX) are quoted for the platform; both lines that name it, in both languages; a control character in the path is escaped. `hook-e2e.sh` and `pre-commit-e2e.sh` run the command the real message prints. |
| `SarifRuleHelpTest` | Every SARIF rule carries `fullDescription`, `help` (text and Markdown) and `helpUri` from the `--explain` catalog: the help text is the explanation without its header; `helpUri` is the provider page exactly when the catalog has one; a rule outside the catalog keeps only its short description; the help is written once per rule (200 findings, one rule) and an empty report has no rules. The Markdown shows the same words as the text for every title, risk and step: each character Markdown reads (`* _ [ ] < > # ~`, the backslash, the backtick and the pipe) is escaped, `https://` links become autolinks with sentence punctuation left outside, a link never takes an angle bracket, and `http://` or a bare `https://` stay text. |
| `AgentHookTest` | `--agent-hook claude-code` with the input Claude Code sends: a `Write` or `Edit` that adds a secret exits 2 with the masked value and the line in the resulting file, and a clean one exits 0 with no output. Only what the call adds counts: rewriting or editing a file that already holds a secret goes ahead, a second, different secret in the same rewrite is the only one reported, a key copied to another file is new there, and a key written in two edits is blocked on the second. `replace_all` true and false, an edit that does not apply (only its new text is checked, lines counted from it), an edit that creates a file, an LF edit on a CRLF file, and `MultiEdit` in order. Every exact format is blocked and never printed; a NUL character, a key escaped as `\uXXXX` in the JSON and a byte-order mark in front of the input do not hide it. `--fail-on` at every level, `--no-fail`, the configuration and `.scannerignore` read from the session's `cwd`, exclusions never applied outside it, `--exclude`, `--max-findings` and `--lang es`. Everything that blocks the call: input that is not JSON or not an object, the wrong event, each missing or mistyped field, an invalid configuration, and content over the size limit (at the limit it is checked, 0 means none); no error repeats the content. Every option that does not apply is refused, and one test runs the real process with stdin. |
| `OwnerReportHtmlTest` | `--format html`. The page starts with its doctype, language, CSP and no-referrer meta, holds no script, `src`, `url()`, `@import`, `http://`, image, frame, form or base, and every link is `https` with `rel="noopener noreferrer"`, with and without findings. A file name, a scanned path and a masked value carrying HTML, quotes, `&`, an event handler, a line break and a bidirectional override: the page parses as XML, holds only elements from an allow-list and no `on*` attribute, has one `h1`, and the file cell, the title and the value come back as the literal (console-safe) text. The status and its colour at every level, the level line in `<code>`, the clear page without table, list or history; each rule once, high first, with its places and link, and a rule outside the catalog escaped without a link; every finding by default (150 rows), `--max-findings` with its notice, masked, short and empty values and the test tag; the same status as the Markdown report; Spanish; the date in UTC on a fixed clock. Through the CLI: every exact format and none printed whole, the exit codes, `--out` with `--quiet` in Spanish, `--reveal` refused, `HTML`, `htm` and `html ` refused, `--max-findings`. `htmlText` on the five characters, an empty string and a reference already escaped. |
| `OwnerReportTest` | `--format markdown`. The status at every `--fail-on` level (red with a finding at the level, yellow below it or in report-only mode, green with none) and its wording for one and several findings; the counts by severity; each rule listed once, high first, with its number of places, its first fix and its revocation link, and a rule outside the catalog falling back to its escaped description; the table high first with masked values, the test-or-example tag, a short value and an empty one; at most 100 rows (exactly 100 shows no notice, 101 shows 100 and says so) or `--max-findings`. A file name, a label and a masked value carrying a pipe, HTML, a link, backticks, a heading and a line break: one row with exactly six column separators, no bare `<` other than the report's own https links, no link and no new line. Spanish. Through the CLI: every exact format listed and none printed whole, the exit code at `all` and with `--no-fail`, `--out` with `--quiet`, `--reveal` refused, `--lang` refused with text, JSON and SARIF, and an unknown format. |
| `McpServerTest` | `--mcp` over stdin and stdout. Protocol: `server/discover`, `_meta` with the version and the client capabilities (each missing, mistyped or unsupported, with the supported list), `initialize` with a supported, an older and a made-up version, requests after it without `_meta`, `ping` before it, and results with `resultType` only in the 2026-07-28 generation. Ids as strings and integers up to 2^53 - 1; `null`, fractions, booleans, objects, arrays, 2^53 + 1 and an overflowing number are invalid requests. Messages that are not JSON, not UTF-8, not an object, a batch, without `jsonrpc` "2.0" or without a method get the matching error and the server goes on; notifications, client responses and blank lines get no answer. A message of exactly 4 MB is read and one byte more is refused; CRLF lines and a last line without a line feed are read; stdout never carries a carriage return. Tools: the list, its order and read-only annotations, an unknown tool, missing or mistyped arguments, unknown argument names, and every `path` that leaves the repository (absolute, a drive letter, `..`). `scan_changes`: an untracked key masked with its rule, line, column and fix; a key already in HEAD counted and not listed, and a new key next to it listed alone; the working tree read rather than the index; deleted, ignored and `.scannerignore` files left out; `path` as a folder, a file and a prefix that must not match; the repository before its first commit; binary and oversized files listed as skipped; `--fail-on` at every level and `--no-fail`; `--max-findings`; every exact format reported and none printed whole; `--lang es`; a file name with accents and spaces; and a file reached through a folder link (a junction on Windows) never read. Start-up: outside a repository, an invalid configuration, each option that does not apply and two folders stop it with exit 2 and nothing on stdout. In one live session, a `.scannerignore` change applies to the next scan and a broken configuration is a tool error. One test runs the real process. |
| `ConsoleEncodingTest` | A real console gets UTF-8 instead of the JVM's conversion only on Windows and only when Git started the process (`GIT_EXEC_PATH` set); empty or blank values do not count, and other systems are never switched. |
| `DemoFixtureTest` | End to end on the small demo project in `src/test/resources/demo-fixture`: exactly seven expected findings, in both formats, with no complete secret in the output. |

### Test secrets

No complete secret-shaped value is committed. The tests build every fake token
at runtime from pieces (`Fake` in `TestSupport.kt`), and the demo fixture holds
`{{NAME}}` markers that the test fills in a temporary directory. All values are
fake: the AWS key has the right shape but is made up (AWS's documented example key is a placeholder since 0.3.0), the Stripe key is the one in
Stripe's public docs, the GitHub tokens fail their checksum, and the JWT has a
fake signature.

### The pre-commit launcher (Python)

```bash
python -m unittest discover -s pre-commit
```

`pre-commit/test_secret_scanner_pre_commit.py`, standard library only: a local jar with the pinned SHA-256 is used
without network and one with another hash is refused without echoing its path; a missing file, a directory and a
blank `SECRET_SCANNER_CLI_JAR`; the first run downloads and the next reuses the copy; a damaged copy is fetched
again; a download that does not match is refused and removed; the size limit at, and one byte over, its value; a
network error names the offline way and leaves no file; `java -version` in every format (`21.0.11`, `1.8.0_392`,
`17`, `25-ea`, none); Java 21 accepted and 20 refused; no Java, an unreadable version, `JAVA_HOME` before `PATH`;
the command line, the hook's args and the exit code; a jar that does not match is never run.

`.github/scripts/pre-commit-e2e.sh` runs the hook through pre-commit itself, with `pre-commit install` and real
`git commit`s: a clean commit, a key in `.env.local` (refused, never printed in full), a guess alone (listed, not
blocking), `args` (`--fail-on medium`, `--lang es`), a wrong `SECRET_SCANNER_CLI_JAR`, and a later commit with a dead
proxy (the kept jar, no network). It also runs the `--explain` command the message prints; with the release jar of
a launcher pinned to 0.4.3 or earlier, which still printed the generic name, it says that check was skipped. CI runs
both on every build.

`.github/scripts/windows-console-e2e.ps1` checks the Spanish messages as a person sees them on Windows. Each case
runs in a new console window set with `chcp` to code page 850, 1252 or 65001, and that console reads its own screen
back: `--explain` in cmd, PowerShell and Git Bash; `git commit` with the hook from cmd and PowerShell; a Git alias;
and PowerShell capturing the output with `[Console]::OutputEncoding` set to UTF-8. It also reports, without failing,
the known gap: PowerShell capturing the output without that setting. CI runs it on Windows. The 0.4.3 jar fails
the three cases Git starts under 850 and 1252.

## Stress suite (on demand)

```bash
./gradlew test -Pstress
```

This runs `StressTest` too and appends one line per case (wall time and peak
heap) to `build/reports/stress/stress-results.txt`. Without `-Pstress` every
stress test is reported as skipped. The build passes the setting to the tests
on every run, and a test fails if it ever stops doing so: before that, the
flag silently did nothing and the stress tests were skipped in a green run. The test JVM has a fixed 512 MB heap, so the numbers
also show what fits in it.

| Case | What it proves |
| --- | --- |
| 50 MB file | A large file is streamed line by line and still finds the one secret at its end. |
| Single 5 MB line, one run of key characters | The quoted-assignment rule stays linear on its worst input. |
| Single 5 MB line of `-eyJ` | The JWT rule stays linear on its worst input. |
| Every pattern at 1 MB | An adversarial 1 MB line for each regex in the detector and the scanner, through the file scanner and through the detector alone. |
| 10,000 small files | Directory walking cost. |
| 300 nested directories | Deep trees, including paths longer than 260 characters on Windows. |
| 100,000 findings | Scanning, text rendering, SARIF rendering and parsing the SARIF back. |

The time budgets are loose on purpose: they catch a quadratic regression or an
out-of-memory error, not a small slowdown.

## Checks I run outside Gradle

- **SARIF schema.** I validate the SARIF the tool writes against the official
  SARIF 2.1.0 JSON schema from OASIS with a JSON Schema validator, plus a
  check that every `artifactLocation.uri` is a valid URI reference. The schema
  is downloaded at check time and not stored in this repository.
- **The action's scan step.** I run the `Run scan` step of `action.yml` with
  bash on a local workspace, passing the inputs as environment variables the
  way the runner does, with a temporary `GITHUB_OUTPUT`. This covers the exit
  status for each `fail-on-find` and `fail-on` value, invalid values, the
  `finding-count` output, and hostile inputs (`$(...)`, quotes and `;` in the
  path, the configuration and the size limit), none of which runs as a command.
  It also checks that workflow commands come back on after an early exit. The build step, `actions/setup-java` and the SARIF upload only
  run on GitHub.
- **The pull request comment step.** I run the `Run scan` and `Comment on the
  pull request` steps of `action.yml` with bash against a local stand-in for
  the GitHub API, which records each request. This covers: a push (no call); a
  first comment (the marker, masked values only, the token as a Bearer
  header and never in the output); the earlier comment on the second page of
  comments being edited, not duplicated; a comment with the marker from
  another user, from another scan path or with an id that is not a number
  (a new comment); no findings with and without an earlier comment; a pull
  request from a fork on `pull_request` (no call) and on `pull_request_target`;
  Dependabot; a 403, a 500, an API that does not answer and a list of comments
  that is not a list (a warning, exit 0); a comment address with a line break,
  a space, a tab, `http`, a bare `https://`, a non-ASCII character or a number
  (not written to the outputs); `pr-comment` values; Spanish; a failed scan
  (the comment is still posted, in red); and the row cap with 60 findings, rows
  of 1250 characters (10 rows) and rows of 6500 characters (no comment, a
  warning). On GitHub, the CI job runs the step without `pull-requests: write`,
  where it must end with a passing step and no comment.
- **The shadow jar.** `./gradlew shadowJar` and then
  `java -jar build/libs/secret-scanner-cli-0.5.0.jar <dir>` on a filled copy of
  the demo fixture, in both formats.
- **Build attestations.** The attest steps run only outside pull requests, so I
  check them on real runs. Before merging a change to them, I run "Native
  binaries" on the branch with `workflow_dispatch`; after the merge, I take the
  jar from the CI run on `main` and the executables from the "Native binaries"
  run on `main`. On each file, `gh attestation verify` has to pass with `--repo`
  and the `--source-ref` it was built from, and fail with:
  - another `--source-ref`;
  - another `--signer-workflow` (`ci.yml` signs the jar, `native.yml` the
    executables);
  - a copy with one byte changed;
  - another repository.

  On the pull request's own runs, I check that the attest steps were skipped.
  Before a release, I verify each file I attach with
  `--source-ref refs/heads/main`.
- **Mutation check.** For each fix in 0.3.0 (suffixes, the byte-order mark,
  redaction placeholders, the AWS example key, console escaping, the column of a
  format, Windows reserved names, the line-free fingerprint, consolidated notices,
  the size limit) I undo the fix and confirm that at least one test fails.

