# Changelog

## Unreleased

### Changed

- **The README says what Code Scanning shows on a pull request.** When the SARIF report is uploaded from a pull
  request, Code Scanning can add its own review comment on the changed line, and that comment and its notification
  email quote the whole value. The action's comment and job summary stay masked. A new section gives the trigger and
  the `upload-sarif: ${{ github.event_name != 'pull_request' }}` input that send results to Code Scanning from pushes
  to the default branch only.

### Fixed

- **A file name in the Markdown report no longer mentions anyone or links an issue.** In the findings table of the job
  summary and the pull request comment, a file named `@someone notes.txt` became a GitHub mention of that user or
  team, which notifies them when the comment is posted, and `notes #1.txt` became a link to issue or pull request 1.
  Escaping with `\` does not stop GitHub there. The file name and the masked value are now code spans, where GitHub
  reads no mention, reference, link or HTML, and every `|` in them is escaped so the table keeps its columns. They show
  the same characters as before, in a monospace font.

## 0.6.0

### Changed

- **The Markdown report (job summary and pull request comment) reads better, on GitHub and in the notification
  email.** The status and the sentence under it sit in a GitHub alert box: red (`CAUTION`) when a finding is at the
  `--fail-on` level, yellow (`WARNING`) when the findings are below it. Counts use the singular or the plural
  ("1 possible secret in 1 file", never "1 file(s)"), and the threshold reads as one plain sentence ("It meets the
  failure threshold `all`."). The provider's page is a named link ("AWS guide") instead of a long address that a narrow
  email breaks in two. The warning that deleting a value does not undo the leak appears once: at the end only when a
  rule's first step does not already say it. The line column is no longer right-aligned, which left the line number
  touching the rule name in the email. The scanned path is shown as code, so nothing in a folder name can become a
  link, a mention or emphasis.
- **Two lines from the console now in the Markdown and HTML reports:** what to do when a value is only a test value or
  an example (an obvious placeholder such as `REPLACE_ME` or `${API_KEY}`, or the path in `.scannerignore`), and the
  `--explain` command that prints every step for a rule.

### Fixed

- **A folder scan, and so the GitHub Action, now reads every file that is not binary by definition.** Up to 0.5.0 it
  read only a list of source and configuration extensions, so a secret in `config.txt`, `README.md`, `main.tf`,
  `terraform.tfvars`, a `Dockerfile`, a script such as `deploy.ps1`, a `.sql` file or a notebook was never reported,
  and neither was a private key in `id_rsa`, `server.pem`, `server.key` or a PuTTY `.ppk` file. `--staged` and the
  agent hook already read those files, so the same file could stop a commit and still pass the Action. Images,
  archives, compiled code, fonts, audio, video and office documents are not opened; binary content behind any other
  name is still skipped and listed. A file's name now decides only how it is read: unquoted `KEY=value` pairs still
  count only in configuration files, and templates and lock files still report exact formats only, so the new files
  add no name + entropy guesses on unquoted lines. `.intellijPlatform` (the IDE sandbox and caches of the IntelliJ
  Platform Gradle plugin) joins the folders a scan skips, and the notice for binary files no longer says "with a text
  extension".

## 0.5.0

### Added

- **`--format html`: the same plain-language report as one page to send or print.** The status, the counts by
  severity, what to rotate first with the provider's revocation page, every finding with masked values only (or the
  first `--max-findings`), and the date and time it was written. `--lang es` writes it in Spanish and `--reveal` is
  refused. File names and the scanned path go in escaped as text, and the page loads nothing: no script, image, font
  or stylesheet, with a Content-Security-Policy that blocks them too. The Markdown report and the HTML page are built
  from the same content, so they cannot disagree.

- **A comment on the pull request, from the Action (`pr-comment: 'true'`).** The same plain-language report, kept in one
  comment that each push edits; it turns green when the findings are gone, and a pull request without findings gets
  none. It needs `pull-requests: write`. Pull requests from forks and from Dependabot, whose token can only read, get
  a notice instead, and a comment GitHub refuses is a warning, never a failed step. Each scan path has its own comment,
  the action edits only one it wrote, and the comment lists 50 findings at most (10 when long file names would not
  fit). New outputs `comment-file` and `comment-url`.

- **A report for whoever decides: `--format markdown`, and a job summary in the Action.** A one-page report in plain
  language: a red, yellow or green status at the `--fail-on` level, the counts by severity, what to rotate first for
  each rule with the provider's revocation page, and the findings with masked values only. The first 100 findings are
  listed by default (`--max-findings` changes it), `--lang es` writes it in Spanish, and `--reveal` is refused, since
  the report is written to be passed on. A file name goes in escaped, so it cannot add a link, HTML, a table column
  or a line break. The Action adds it to the job summary on every run, failed runs included, with no token or extra
  permission; `job-summary: 'false'` leaves it out, `lang: 'es'` translates it, and the `summary-file` output gives its
  path.

- **A guard for coding agents: `--agent-hook claude-code`.** Set as a Claude Code `PreToolUse` hook on `Write` and
  `Edit`, it reads each call before it runs and blocks it (exit 2) when the file would gain a secret, so the value
  never reaches the disk. The agent reads the reason: where, which rule, the masked value, and to read the value from
  an environment variable that the user fills in. Only what the call adds counts, so a key written in two edits is
  caught and an edit to a file that already holds one is not stopped for it. It blocks on exact formats by default,
  like the commit hook, and reads the configuration and `.scannerignore` from the session's working directory.
  Input it cannot read, an invalid configuration and content over the size limit block the call too.

- **An MCP server for coding agents: `--mcp`.** A local Model Context Protocol server on stdin and stdout, for any
  agent that speaks MCP (Claude Code, Codex, Cursor). Its `scan_changes` tool checks the files that differ from the
  last commit, untracked ones included, and returns the secrets they add: file, line, rule, the masked value, whether
  it blocks at the `--fail-on` level, and how to fix it. A secret already in the last commit of the same file is
  counted, not listed. `explain_rule` gives the risk and the steps to revoke or rotate a credential. It serves one
  repository, reads nothing outside it (a `path` that leaves it is refused, and so is a file reached through a folder
  link), and reads the configuration and `.scannerignore` again on each call. It speaks MCP 2026-07-28 and the
  earlier 2025-11-25 and 2025-06-18.

- **Signed build attestations.** The jar and each native executable built on `main` get a signed build
  attestation (Sigstore, through GitHub's `actions/attest`), made only after every check in that run passed.
  `gh attestation verify <file> --repo GapHunterLabs/secret-scanner-cli --source-ref refs/heads/main` checks that
  the file is the one a workflow of this repository built from `main`; a changed file, or one built from another
  branch or repository, fails. Pull requests never get one. Of the files already released, only the 0.4.4 jar
  has one: the first attested build on `main` used the same source and produced the same bytes.

### Changed

- **The README is easier to start with.** A quick start right after the introduction (download the release jar,
  check its SHA-256, scan a folder, read the result), then a table of contents. The GitHub Action fragments for
  gradual adoption and report-only runs now start at column 0 and say which step of the full workflow they
  replace, so they no longer mix two indentation levels.

## 0.4.4

### Added

- **Each SARIF rule carries its fix.** Every rule in the SARIF report now has a `fullDescription`, a `help` with
  the risk and the numbered steps from `--explain` (as text and as Markdown), and a `helpUri` with the provider's
  page on revoking that credential when there is one. Code Scanning shows a rule's help next to its alerts, so
  the steps are in the alert itself. The help is in English and is written once per rule, not once per finding.

### Fixed

- **On Windows, the Spanish commit message keeps its accents in cmd and PowerShell.** "Todavía no está" showed
  as "Todava no est": Git switches the console's output code page to UTF-8 while a hook runs and leaves the
  input code page as it was (850 or 1252 on a Spanish or Western Windows), and Java picks its console encoding
  from the input one, so the console dropped every accented letter. When Git started the tool (a hook, an alias)
  on Windows, it now writes UTF-8 to the console.

- **The commit message's `--explain` step names a command that runs.** It said `secret-scanner-cli --explain
  <RULE>`, a command that exists only if the tool is on `PATH` under that name. A jar run with `java -jar` or the
  pre-commit framework hook, whose jar lives in pre-commit's cache, had no such command. The step now names the
  command that runs this same tool: `java -jar` and the jar's path (with this JVM's full path when the `java` on
  `PATH` is another one), or the native executable's path. On Windows the path is written with `/`, which Git
  Bash and Java both read, and a path with a space or another character a shell reads is quoted.

## 0.4.3

### Added

- **A hook for the pre-commit framework.** Add `GapHunterLabs/secret-scanner-cli` with the hook id
  `secret-scanner-cli` to `.pre-commit-config.yaml`. It runs the same `--staged` scan as `--install-hook`, with the
  same messages and the same default (exact formats block, name + entropy guesses are listed and shown). pre-commit
  installs a small Python launcher; it needs Java 21. The first run downloads the release jar of that version from
  GitHub Releases, checks it against its recorded SHA-256 before every run, and keeps it, so later commits work
  offline. `SECRET_SCANNER_CLI_JAR` names a local copy instead, held to the same SHA-256. The privacy policy
  describes that one download.

## 0.4.2

### Fixed

- **A folder scan reads dotenv files whatever they end in.** `.env.local`, `.env.production`, `docker.env.prod`,
  `.env.bak` and `.envrc` were never opened: a folder scan picked files by extension, and theirs is `local`,
  `production`... Only `--staged` and a file named on the command line read them. In templates such as
  `.env.example` only exact formats are reported, as before for other templates.
- **Fewer false name + entropy findings.** It no longer reports code that reads a variable (`ENV['TOKEN']`,
  `os.environ["SECRET"]`, `getenv("KEY")`, `process.env.API_KEY`), OpenAPI and JSON Schema pointers
  (`#/components/schemas/Token`), `${{ secrets.X }}`, `$$VAR`, `{name}` parameters, an identifier passed with a
  trailing comma, or a made-up value spelled out in short words (`room-token-123`, `my_api_key_12345`). On two
  public repositories the name + entropy findings went from 39 to 10 and from 184 to 52; the exact-format findings
  stayed the same (15 and 5).
- **`my_` placeholders** such as `my_api_key_12345` are no longer reported (a known gap since 0.1.0).

### Known gaps

- Password words do not mark a made-up value: `Summer-Password-2024` is still reported, because a person can choose
  it. A value with a part longer than 10 characters (`sk-test-supersecret-12345`) is still reported too.
- Test values that look generated (`sk-1234567890abcdef`, AWS's documented example secret key) are still reported;
  in test and example paths they carry the `test-or-example` tag.

## 0.4.1

### Added

- **An icon** in `docs/media/` (SVG for light and dark backgrounds, PNG at 256 and 512 px), shown at the top of
  the README.

### Changed

- **The native executables are attached to the release** (since v0.4.0), each with a `.sha256` file, built by
  the workflow run on the release commit. They are still a preview and not code-signed; the README says how to check
  them before running one.

### Fixed

- **The GitHub Action works in repositories that do not use Gradle.** It set up Java with `cache: 'gradle'`, and
  `actions/setup-java` looks for the files that key that cache in the calling repository, not in the action's
  own folder. Without them it failed the step, so the action stopped before scanning in every repository without
  Gradle files, on Linux, macOS and Windows. I confirmed it at `@v0.4.0`; every earlier tag asks for the same
  cache. The action no longer asks for
  that cache; a test fails if it comes back. I found it by running the published `@v0.4.0` from a separate
  repository.

## 0.4.0

### Added

- **Native executables, built in CI.** A new workflow builds the tool with GraalVM Native Image on Linux (x64),
  macOS (arm64) and Windows (x64), so it can run without a JDK. Each executable is checked against the jar it was
  built from: the same findings in text, JSON and SARIF, and the same fingerprints. For now the executables are
  kept as workflow artifacts; they are not attached to a release yet.
- **`--explain <RULE>` says what to do about a finding.** For each of the 33 rules: what it finds, why it matters,
  and the steps to fix it, with a link to the provider's own page on revoking or rotating that credential where
  there is one (checked on 2026-12-03). `--lang es` prints it in Spanish. It reads no file and makes no network call.
- **A pre-commit hook that stops a secret before it is committed.** `--install-hook` writes it; `--uninstall-hook`
  removes it, and neither ever touches a hook it did not write. The hook runs `--staged`, which scans the content
  staged in the Git index (also the temporary index of `git commit -a`), not the files on disk, and says what to do
  before committing, in English or Spanish. By default only exact formats block the commit; name + entropy guesses
  are listed. The hook pins the tool's SHA-256. CI checks it end to end with real commits on Linux, macOS and Windows.

### Changed

- **The GitHub Action runs on Node 24 actions.** `actions/setup-java` and `github/codeql-action/upload-sarif` are
  pinned to releases that run on Node 24, so a workflow using this action no longer gets the Node 20 deprecation
  warning. They stay pinned to a full commit SHA.

### Fixed

- **Output to a pipe or a file is UTF-8 on every platform.** On Windows it used the platform encoding
  (often Windows-1252), so a JSON or SARIF report with a non-ASCII path was not valid UTF-8. A console keeps its own
  code page.

- **Self-verification works in a native executable.** `--self-sha256`, `--expect-sha256` and the `sha256` in the
  JSON and SARIF reports hash the jar on a JVM and the executable itself in a native image. Neither mode falls back
  to the other: on a JVM the process executable is `java`, and hashing it would let any jar pass a check pinned to
  the JDK. When the tool cannot find its own file, both flags still stop with exit 2.

## 0.3.2

### Fixed

- **Fewer false positives in source code.** An unquoted `KEY=value` counts only in configuration and shell files
  (`.env`, `.properties`, `.ini`, `.cfg`, `.conf`, `.toml`, YAML, `.sh`, `.bash`, and a dotenv variant such as
  `.env.local` named on the command line). In other files an expression
  such as `privateKey = environment("PRIVATE_KEY")` or `password = os.getenv("DB_PASSWORD")` is no longer reported
  as a value. Quoted secrets in source code are still found.
- **Minified lines skip the name + entropy guess.** Lines longer than 2,000 characters are checked only for the
  exact formats (GitHub, AWS, Stripe and the rest), which are searched on every line as before.

## 0.3.1

### Changed

- **The GitHub Action no longer builds the tool on every run.** Used at a release tag (`@v0.3.1` or later), it
  downloads the jar attached to that release and checks it against the SHA-256 stored in `checksums/`. A jar that
  does not match stops the step instead of falling back to a build. Branches, commit SHAs, older tags and a failed
  download still build from source.

### Fixed

- Invisible characters in the sources (bidirectional controls, line separators, byte-order marks) are written as
  escapes, and a test keeps raw ones out. Nothing the tool does changes.

## 0.3.0

### Fixed

- **Key names with suffixes.** `API_KEY_1`, `DB_PASSWORD_PROD`, `AUTH_TOKEN_V2` and
  `apiKeyProd` were never checked, because the credential noun had to be the last
  word. Environment and numbering suffixes (`_1`, `_PROD`, `_DEV`, `_STAGING`,
  `_PRIMARY`, `_SECONDARY`, `V2`...) are now dropped first, and every naming
  convention (camelCase, PascalCase, kebab-case, snake_case, dotted) is split into
  words the same way.
- **A UTF-8 byte-order mark hid the first line.** `API_TOKEN=...` on line 1 of a
  `.env` saved with a BOM was not reported. The mark is now honored and removed.
- **UTF-16 files** (with or without a byte-order mark) are now read; they were a
  documented blind spot.
- **Column numbers.** An exact format in the middle of a line was always reported at
  column 1; it now gets its real column and an end column. A value is located at the
  assignment that matched, not at its first appearance on the line. SARIF declares
  `columnKind: utf16CodeUnits`.
- **`--out` problems are caught before the scan.** A Windows reserved device name
  (`con.sarif`, `nul.json`) used to send the report to the console device and exit 1
  with no file; an invalid file name was only found after the whole scan. Both, plus
  a read-only file or directory, are now exit 2 before anything is read, with the
  path and the cause.
- **Flags.** A single-value flag given twice (`--format text --format sarif`) used
  to keep the last one silently; it is now an error, like every new conflicting pair.
- **Placeholders.** AWS's documentation example key (ending in `EXAMPLE`) and a token
  body made of redaction characters (`ghp_XXXX...`, `sk-proj-****...`) are no longer
  reported; one real character in ten is enough to report it again.
- **Console output.** Control characters, ANSI escape sequences and bidirectional
  overrides in file names, links or descriptions are printed as visible `\uXXXX`.

### Changed

- **Binary content behind a text extension** (a NUL byte in the first 8 KB) is skipped
  and listed instead of being read as text.
- **Report paths** in text output are relative to the working directory when the
  scanned folder is inside it (`src/Config.kt` when scanning `src`), the same paths
  SARIF already used.
- **Descriptions** no longer carry the first characters of a secret; every format
  shows a masked view instead (`abcd...wxyz`).
- **Skipped links** are reported in one line per run (the first five and a count),
  not one line each.

### Added

- `--format json`, and SARIF rule metadata (`security-severity`, default level),
  per-finding levels and stable `partialFingerprints`.
- Severity per rule and `--fail-on all|medium|high|none`.
- `--quiet`, `--verbose`, and a summary: files scanned and skipped by reason,
  findings by rule and severity, duration.
- `.secret-scanner.json` configuration, `--config`, `--no-config`.
- `.scannerignore` and `--exclude` (a subset of gitignore patterns).
- Several paths in one run, directories and files mixed; a file reached twice is
  read once.
- `--max-file-size` (default 25 MB) and `--max-findings`.
- `--reveal <N>` to show more of each secret on purpose.
- `--dry-run`.
- `--self-sha256` and `--expect-sha256`; the jar's SHA-256 in JSON and SARIF.
- A `test-or-example` tag for findings under test, fixture and example paths.
- Ten exact formats: Atlassian API token, Doppler, age secret key, Linear, Postman,
  Grafana service account, Square access token, PuTTY private key, Azure Storage
  account key, bcrypt hash; the private key rule now covers every PEM and PGP header.
- GitHub Action: `fail-on`, `config` and `max-file-size` inputs; third-party actions
  pinned by commit SHA; workflow commands switched off around the tool's output.
  The repository's CI declares `permissions: contents: read`.

## 0.2.0

- Links that lead outside the scanned folder are not followed by default
  (`--follow-external-links` restores 0.1.0's behavior).
- The plugin's 22 exact formats and its strict name + entropy check; ReDoS fixes,
  SARIF paths relative to the repository, and CLI edge cases.

## 0.1.0

- First release.
