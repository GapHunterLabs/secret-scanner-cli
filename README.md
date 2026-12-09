<p><picture><source media="(prefers-color-scheme: dark)" srcset="docs/media/icon-dark.svg"><img src="docs/media/icon.svg" width="96" height="96" alt="secret-scanner-cli icon"></picture></p>

# secret-scanner-cli

Local, offline secret scanning from the command line or a GitHub Action:
no IDE required. It detects 32 credential formats by their exact shape, plus
a name + Shannon-entropy check for a real credential assigned to a
credential-named key. Text, JSON and SARIF output; SARIF goes straight
into GitHub Code Scanning.

The name + entropy check is the strict one: the key's last word has to
be the credential noun (`api_token`, `DB_PASSWORD`; not `token_url` or
`secretName`), whatever the naming convention, and with environment or
numbering suffixes removed first (`API_KEY_1`, `DB_PASSWORD_PROD`,
`apiKeyV2`). References (`${VAR}`, `%VAR%`, `{{ secrets.X }}`,
`#/components/schemas/Token`), code that reads a variable (`ENV['TOKEN']`,
`os.getenv("TOKEN")`, `process.env.TOKEN`), paths, URLs without
credentials, sentences, slugs and placeholders are not reported, nor are
made-up values spelled out in short words (`room-token-123`). Password
words don't count for that last rule: `Summer-Password-2024` is still
reported, since a person can choose it. In template and generated files (`*.example`, `*.sample`,
lockfiles) only the exact formats are checked. On four of my own
repositories it cut the name + entropy findings from 75 to 0, 3 to 1,
and 227 to 147 (the rest are cryptography test vectors in a vendored Go
toolchain), while the exact-format findings stayed the same.

**Status: v0.6.1.** I built it as a companion to my
[api-security-companion](https://github.com/GapHunterLabs/api-security-companion)
IntelliJ plugin, for teams that don't use a JetBrains IDE or want the check in
CI. [`SecretDetector.kt`](src/main/kotlin/dev/gaphunter/scannercli/SecretDetector.kt)
carries the plugin's detection rules: I port them by hand, on purpose, instead
of sharing a module, and the file header says where this copy differs. What
changed in each version is in [CHANGELOG.md](CHANGELOG.md).

## Quick start

With Java 21, download the release jar and point it at a folder:

```bash
curl -LO https://github.com/GapHunterLabs/secret-scanner-cli/releases/download/v0.6.1/secret-scanner-cli-0.6.1.jar
sha256sum secret-scanner-cli-0.6.1.jar    # compare with the release notes
java -jar secret-scanner-cli-0.6.1.jar my-repo
```

```text
my-repo/.env:1:19: [AWS_ACCESS_KEY] [high] Looks like an AWS access key ID (AKIA...P8WZ)

secret-scanner-cli: 1 finding(s) in my-repo
secret-scanner-cli: scanned 2 file(s), 49 bytes, in 0.14 s
secret-scanner-cli: by rule: AWS_ACCESS_KEY 1
secret-scanner-cli: by severity: 1 high
```

Each finding is one line: file, line and column, the rule, its severity and a
masked view of the value, never the whole secret. The exit code is 1 when there
is a finding and 0 when there is none. From there, `--explain AWS_ACCESS_KEY`
says how to fix it, and `--install-hook` stops the next commit that carries a
secret ([Stop a secret before it is committed](#stop-a-secret-before-it-is-committed)).

## Contents

- [Install / build](#install--build), the [native executables](#native-executables-preview-not-signed), and [where a release file came from](#check-where-a-release-file-came-from)
- [Usage](#usage)
- [Output formats](#output-formats)
- [What it detects](#what-it-detects), and [what to do about a finding](#what-to-do-about-a-finding)
- [Stop a secret before it is committed](#stop-a-secret-before-it-is-committed), also [with the pre-commit framework](#with-the-pre-commit-framework)
- [Stop a secret before a coding agent writes it](#stop-a-secret-before-a-coding-agent-writes-it), and [let a coding agent check its own changes (MCP)](#let-a-coding-agent-check-its-own-changes-mcp)
- [Configuration and exclusions](#configuration-and-exclusions), and [reducing false positives](#reducing-false-positives-without-losing-coverage)
- [GitHub Action](#github-action), [the job summary](#the-job-summary),
  [the pull request comment](#a-comment-on-the-pull-request) and
  [what Code Scanning quotes on a pull request](#code-scanning-on-pull-requests-quotes-the-whole-line)
- [Links that leave the scanned folder](#links-that-leave-the-scanned-folder)
- [What this tool is not](#what-this-tool-is-not)
- [Privacy](#privacy)
- [Support this project](#support-this-project)
- [License](#license)

## Install / build

Requires JDK 21.

```bash
git clone https://github.com/GapHunterLabs/secret-scanner-cli.git
cd secret-scanner-cli
./gradlew shadowJar
java -jar build/libs/secret-scanner-cli-0.6.1.jar --help
```

### Native executables (preview, not signed)

The [Native binaries](.github/workflows/native.yml) workflow builds the tool as a
native executable for Linux (x64), macOS (Apple Silicon, arm64) and Windows (x64),
so it runs without a JDK. Before an executable is kept, the workflow checks it
against the jar it was built from: the same findings in text, JSON and SARIF, the
same fingerprints, and its own SHA-256 self-check.

Since v0.4.0 I attach them to each
[GitHub Release](https://github.com/GapHunterLabs/secret-scanner-cli/releases), each
with a `.sha256` file, and the release notes list their hashes. They are a preview:
the jar above is still the supported way to run the tool.

**I don't code-sign these executables.** On macOS that has consequences:

- The macOS executable is not signed with an Apple Developer ID and is not
  notarized by Apple.
- A file your browser downloads is marked as quarantined. The first time you run
  a quarantined program that is not notarized, Gatekeeper blocks it, from Terminal
  too, and says Apple could not verify it.
- Since macOS 15 (Sequoia), Control-click and Open no longer get past that block.
  To run it anyway, open System Settings, then Privacy & Security, and click
  Open Anyway for the blocked program. macOS keeps that exception.
- You can also remove the quarantine mark yourself with
  `xattr -d com.apple.quarantine secret-scanner-cli-macos-arm64`. Either way, you
  are deciding to trust the file without Apple's check, so verify it first.
- It is built for Apple Silicon only. On an Intel Mac, use the jar.

On Windows, an unsigned executable can trigger a SmartScreen warning. Linux has no
such check.

A download does not keep file permissions, so on Linux and macOS make the file
executable first:

```bash
chmod +x secret-scanner-cli-macos-arm64
```

Then check its SHA-256 before you run it:

```bash
shasum -a 256 secret-scanner-cli-macos-arm64                    # macOS
sha256sum secret-scanner-cli-linux-x64                          # Linux
certutil -hashfile secret-scanner-cli-windows-x64.exe SHA256    # Windows
```

Compare the result with two sources. The `.sha256` file next to it shows the
download is intact; since it comes from the same place, it can't show where the
file came from. The "Record the SHA-256" step in the log of the workflow run that
built it (the release notes link to that run) prints the same hash from GitHub's
side, so a match there shows the file is the one that run built. Once the
executable runs, `--self-sha256` prints the hash of the file itself.

### Check where a release file came from

The jar and each executable built on `main` come with a signed build
attestation. The workflow run that built the file signs, through
[Sigstore](https://www.sigstore.dev/), a record of its SHA-256, this repository,
the commit and the workflow. It signs only after every check in that run has
passed. The [GitHub CLI](https://cli.github.com/) checks it:

```bash
gh attestation verify secret-scanner-cli-linux-x64 \
  --repo GapHunterLabs/secret-scanner-cli --source-ref refs/heads/main
```

The command is the same for the jar or any other executable. A file changed
after the build, or built from a branch other than `main` or in another
repository, fails the check. Once a file passes, pin its SHA-256 with
`--expect-sha256` (the hook that `--install-hook` writes already does).
I added attestations after 0.4.4 shipped, so older release files have only the
SHA-256 checks above, with one exception: the 0.4.4 jar passes. The build is
reproducible, and the first build on `main` with attestations used the same
source as 0.4.4, so it produced the same bytes. That attestation names the later
commit (`2502a4b`), not the `v0.4.4` tag. The 0.4.4 executables, and every file of
earlier releases, have no attestation. An attestation is not code signing: macOS
and Windows still treat the executables as described above.

## Usage

```text
java -jar secret-scanner-cli-0.6.1.jar [path...] [options]

  path...             Directories and/or files to scan (default: current directory)
  --format <fmt>      Output format: text (default), sarif, json, markdown or
                      html (markdown and html: a plain-language report with
                      masked values only; html is one page to send or print)
  --out <file>        Write the report to a file instead of stdout
  --fail-on <level>   Exit 1 only for findings at this severity or above:
                      all (default), medium, high, or none
  --no-fail           Always exit 0 (same as --fail-on none)
  --quiet             Only findings and errors: no banner, summary or notices
  --verbose           List every skipped file and link, and the run's numbers
                      (images, archives and other binary formats are not listed)
  --config <file>     Read this JSON configuration instead of ./.secret-scanner.json
  --no-config         Ignore ./.secret-scanner.json and ./.scannerignore
  --exclude <glob>    Leave out matching paths (repeatable; gitignore-style)
  --max-file-size <MB>
                      Skip larger files (default 25, 0 = no limit)
  --max-findings <N>  List at most N findings (the exit code still counts all)
  --reveal <N>        Show the first N characters of each secret (1-64);
                      by default only a masked view like abcd...wxyz
  --dry-run           Check flags, configuration and paths, count the files
                      that would be read, and exit without reading them
  --follow-external-links
                      Also scan through links (symlinks, junctions) that lead
                      outside the scanned folder; not followed by default
  --staged            Scan what is staged for the next commit (the Git index,
                      not the files on disk) and say what to do before
                      committing; blocks on high findings unless --fail-on
                      or failOn says otherwise
  --install-hook      Install a Git pre-commit hook that runs --staged
  --uninstall-hook    Remove that hook (never a hook it did not write)
  --explain <RULE>    Print what a rule finds, why it matters and how to fix it,
                      then exit (for example --explain AWS_ACCESS_KEY)
  --agent-hook claude-code
                      Run as a Claude Code PreToolUse hook on Write and Edit
  --mcp [folder]      Run as an MCP server on stdin and stdout
  --lang <code>       Language of --explain, --staged, the hook, --agent-hook,
                      --mcp, --format markdown and html: en (default) or es
  --self-sha256       Print the SHA-256 of this jar or executable and exit
  --expect-sha256 <hex>
                      Refuse to scan (exit 2) unless this jar or executable
                      has that SHA-256
  --banner / --no-banner
  --version, -h / --help

Exit codes: 0 = no findings at the --fail-on level, 1 = findings at that level,
2 = usage, configuration or path error (always before any file is read).
```

Example:

```text
$ java -jar secret-scanner-cli-0.6.1.jar my-repo
my-repo/.env:1:19: [AWS_ACCESS_KEY] [high] Looks like an AWS access key ID (AKIA...WZ8K)
my-repo/tests/fixtures/app.yaml:4:13: [GENERIC_HIGH_ENTROPY] [medium] Assigned to 'API_KEY_PROD' and looks like a real credential, not a placeholder or a reference (q7Lm...3Nb6) [test-or-example]

secret-scanner-cli: 2 finding(s) in my-repo
secret-scanner-cli: scanned 214 file(s), 1.8 MB, in 0.41 s; skipped 1 (1 too large)
secret-scanner-cli: by rule: AWS_ACCESS_KEY 1, GENERIC_HIGH_ENTROPY 1
secret-scanner-cli: by severity: 1 high, 1 medium
```

A file path, a link or a description is printed with every control
character (ANSI escape sequences included) and every bidirectional override
shown as a visible `\uXXXX`, so a crafted file name cannot rewrite your
terminal or a CI log.

## Output formats

| Format | Where it goes | What it carries | Use it for |
| --- | --- | --- | --- |
| `text` | stdout (or `--out`) | One line per finding (`path:line:column: [RULE] [severity] description (masked)`), then the summary | People, local runs |
| `sarif` | stdout (or `--out`); the summary goes to stderr | SARIF 2.1.0: rule metadata with `security-severity` and, for each rule, the fix from `--explain` (`help` in text and Markdown, and `helpUri`, the provider's page on revoking that credential, when there is one), `error`/`warning` level per finding, start and end column (`columnKind: utf16CodeUnits`), a stable `partialFingerprints` entry, and the run's numbers in `runs[0].properties` | GitHub Code Scanning and other security dashboards |
| `json` | stdout (or `--out`); the summary goes to stderr | `tool` (name, version, jar SHA-256), `summary` (counts by rule and severity, files scanned and skipped, duration) and `findings` (path, line, columns, rule, severity, masked value, fingerprint, tags) | Scripts and other automation |
| `markdown` | stdout (or `--out`); the summary goes to stderr | A report in plain language: the status in a GitHub alert box (a red `CAUTION` alert when a finding is at the `--fail-on` level, a yellow `WARNING` alert when there are findings below it, a green heading when there are none), the counts by severity, what to rotate first for each rule with a link to the provider's revocation page, what to do when a value is only a test value, the `--explain` command for every step, and a table of findings with masked values. The first 100 findings by default (`--max-findings` changes it); `--lang es` writes it in Spanish | A GitHub job summary or comment, or a report for whoever decides what happens next |
| `html` | `--out report.html` (or stdout); the summary goes to stderr | The same report as `markdown`, as a single HTML file with its own style and print style, and the date and time it was written (UTC). Every finding by default (`--max-findings` limits it); `--lang es` writes it in Spanish. The page loads nothing: no script, image, font or stylesheet from anywhere, and a Content-Security-Policy blocks them as well. It shows the scanned path as you typed it, so scan a relative path (`.`) when the report leaves your machine | A report to send by email or attach to an audit, for someone who does not use GitHub |

No format ever contains a complete secret. By default each secret is shown
as its first 4 and last 4 characters (`abcd...wxyz`) when it has 16 or more,
its first 2 when it has 8 to 15, and nothing below that. `--reveal <N>` shows
the first N characters (at most 64) when you need to tell two keys apart; the
Markdown and HTML reports refuse it, since they are written to be passed on. A
file name goes into the Markdown report escaped, so it cannot add a link, HTML,
a table column or a line break, and into the HTML report escaped as text, so it
cannot add an element, an attribute or a script.

The SARIF fingerprint is built from the rule, the path, a SHA-256 of the
secret and which occurrence of that secret in that file it is. It has no line
number, so a finding that moves down a few lines is the same alert on the next
run, and the secret itself never goes into it.

## What it detects

| Severity | Rules |
| --- | --- |
| high | AWS access key, GitHub token (classic and fine-grained), GitLab, Slack token and webhook, Stripe, OpenAI, Anthropic, Hugging Face, Groq, Perplexity, npm, PyPI, SendGrid, Shopify, DigitalOcean, Databricks, HashiCorp Vault, JWT, private key headers (PEM and PGP), PuTTY private key, age secret key, Azure Storage account key in a connection string, Atlassian, Doppler, Linear, Postman, Grafana service account, Square access token |
| medium | Google API key (it may be a Firebase web key, public by design), bcrypt password hash, and the name + entropy check (`GENERIC_HIGH_ENTROPY`) |

Several of the 0.3.0 shapes follow the public rule set of
[gitleaks](https://github.com/gitleaks/gitleaks) (MIT), where I left out the
ones that need a nearby keyword to be precise. Findings under a test or example
path (`test/`, `fixtures/`, `examples/`, `*Test.kt`, `*.spec.ts`, `test_*.py`...)
are tagged `test-or-example`; their severity does not change, because a real
token committed in `tests/` is still a leak.

### What to do about a finding

`--explain <RULE>` prints what a rule finds, why it matters and the steps to fix
it, with a link to the provider's own page on revoking or rotating that
credential where there is one. `--lang es` prints it in Spanish.

```text
$ java -jar secret-scanner-cli-0.6.1.jar --explain AWS_ACCESS_KEY
AWS_ACCESS_KEY (high): An AWS access key ID, usually stored next to its secret access key.

Risk: Anyone who can read this file can act as you, or as your app, in AWS until the credential is revoked.

What to do:
  1. Revoke or rotate it in AWS now. Deleting it from the file does not undo the leak: it stays in Git history and in every copy already pushed or shared.
  2. How to do it, from AWS: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
  3. Put the new value in an environment variable or a secret manager, not in the code, and keep files such as .env out of Git with .gitignore.
  4. If the file was already pushed or shared, check AWS's activity or usage logs for anything you don't recognize.
```

Every rule has an explanation, including `GENERIC_HIGH_ENTROPY`. I checked each
provider link on 2026-12-03 (the page answered and covers revoking, deleting or
rotating the credential); providers move their pages, so a link can go stale.
`--explain` reads nothing and makes no network call.

## Stop a secret before it is committed

```bash
cd my-repo
java -jar /path/to/secret-scanner-cli-0.6.1.jar --install-hook
```

That writes a Git pre-commit hook. From then on every `git commit` scans what
is staged and, when it finds a credential, stops the commit and says what to
do, in plain words:

```text
secret-scanner-cli: this commit was stopped. 1 secret in the staged files:

  .env:1:19  AWS_ACCESS_KEY (high)  AKIA...P8WZ

AWS_ACCESS_KEY: An AWS access key ID, usually stored next to its secret access key.
  Risk: Anyone who can read this file can act as you, or as your app, in AWS until the credential is revoked.
  It is not in Git history yet: the commit was stopped before it was made. To fix it:
    1. Take the value out of the file and load it from an environment variable or a secret manager. Keep files such as .env out of Git with .gitignore.
    2. Stage the fixed file again (git add -- .env) and commit.
    3. If this value was ever committed, pushed or shared before, it is already exposed: revoke or rotate it (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html). java -jar /path/to/secret-scanner-cli-0.6.1.jar --explain AWS_ACCESS_KEY lists every step.

Not a secret? Make it look like a placeholder (REPLACE_ME, ${API_KEY}) or add its path to .scannerignore.
```

The message is written for whoever makes the commit, a person or a coding
agent: each step is a concrete action. `--install-hook --lang es` writes it in
Spanish. The `--explain` step names the command that runs this same tool, so
it can be copied as it is: `java -jar` and the jar's path, or the native
executable's path. That includes the jar the pre-commit framework hook keeps
in its own cache. The message shows that local path; the tool never sends it
anywhere.

On Windows the accents show in cmd, PowerShell and Git Bash consoles, whatever
their code page. To keep the output of any run in a PowerShell variable, set
`[Console]::OutputEncoding = [Text.Encoding]::UTF8` first: output that goes to
a pipe is always UTF-8 (JSON and SARIF need it), and PowerShell reads a pipe
in the console's code page.

How the hook behaves:

- **It scans the staged content, not the files on disk.** With a file partly
  staged, the two differ, and the commit is what leaks. It also follows the
  temporary index that `git commit -a` and `git commit <path>` use.
- **Every staged file counts**, whatever its extension or folder (`.env.local`,
  a file under `node_modules`), except paths excluded in `.scannerignore` or
  the configuration at the repository root. Binary files, symlinks and
  submodules are skipped.
- **By default it blocks on exact formats only.** The name + entropy guesses
  (`GENERIC_HIGH_ENTROPY`) are listed without stopping the commit. `failOn` in
  `.secret-scanner.json` (or `--fail-on`) changes that.
- **It pins the tool it runs.** The hook calls this exact jar or executable
  with `--expect-sha256`, so a different file at that path is refused. After
  updating the tool, run `--install-hook` again.
- **It never overwrites a hook it did not write.** If a `pre-commit` hook is
  already there, `--install-hook` leaves it as it is and prints the line to add
  to it. With husky, add that line to `.husky/pre-commit`. `--uninstall-hook`
  removes only its own hook.
- Git skips every hook with `git commit --no-verify`. A pre-commit hook is a
  safety net on your machine; the GitHub Action below is the check that does
  not depend on it.

`--staged` also runs on its own (`--format json` or `sarif` for scripts),
without the hook.

### With the pre-commit framework

If the repository already uses [pre-commit](https://pre-commit.com) (from
v0.4.3), add this to `.pre-commit-config.yaml` instead of `--install-hook`:

```yaml
repos:
  - repo: https://github.com/GapHunterLabs/secret-scanner-cli
    rev: v0.6.1
    hooks:
      - id: secret-scanner-cli
        # args: ['--fail-on', 'medium', '--lang', 'es']
```

It runs the same `--staged` scan, with the same messages and the same default:
exact formats block the commit, name + entropy guesses are listed.

- **It needs Java 21 or newer** on `PATH` or in `JAVA_HOME`. pre-commit itself
  installs only a small Python launcher.
- **The first run downloads the release jar** of that version from this
  repository's GitHub Releases. Before every run, the launcher checks the jar
  against the SHA-256 recorded for that release, so a different jar is never
  run. It keeps the jar inside pre-commit's own environment for the hook, so
  later commits work offline. `pre-commit clean` removes it.
- **Offline or behind a mirror:** download the jar yourself and set
  `SECRET_SCANNER_CLI_JAR` to its path. It is held to the same SHA-256.
- **pre-commit's `files`, `exclude` and `types` do not narrow it**, since it
  scans everything staged. Use `.scannerignore` or the configuration file.
- `args` go to the tool after `--staged`: `--fail-on`, `--lang`, `--config`,
  `--exclude`, `--format`.

### How files are read

- Every file is read except build output, dependency folders, VCS metadata, the
  IntelliJ Platform Gradle plugin's IDE sandbox (`.intellijPlatform`) and
  formats that are binary by definition (images, archives, compiled code, fonts,
  audio, video, office documents), which are not opened. That includes files
  without an extension (`Dockerfile`, `id_rsa`), keys (`.pem`, `.key`, `.ppk`),
  Terraform, SQL, Markdown and plain text. A folder scan, `--staged`, the agent
  hook and the MCP server read the same files.
- A file's name decides how it is read, not whether: unquoted `KEY=value` pairs
  count only in configuration files (`.env` and its variants such as
  `.env.local` or `.envrc`, `.properties`, `.ini`, `.yml`, shell scripts...), and
  in templates such as `.env.example` and in lock files only exact formats count.
- A file larger than `--max-file-size` (25 MB by default) is skipped and listed.
- A NUL byte in the first 8 KB means binary content behind a text extension: the
  file is skipped and listed (the same rule git uses).
- A UTF-8 or UTF-16 byte-order mark is honored and is not part of line 1. UTF-16
  without a mark is recognized by its NUL pattern. Latin-1 and Windows-1252 files
  are read with one replacement character per invalid byte, so columns stay one
  per byte, as those editors show them.
- Line and column numbers are exact for exact formats anywhere on a line; a column
  counts UTF-16 code units, so a tab counts as one.

## Stop a secret before a coding agent writes it

Since 0.5.0.

A coding agent can put a key into a file before anyone reads the diff. With
Claude Code, `--agent-hook claude-code` runs as a `PreToolUse` hook on the
`Write` and `Edit` tools. Claude Code hands each of those calls to the hook
before it runs; when the file would gain a secret, the hook blocks the call, so
the value never reaches the disk. Add this to `.claude/settings.json` in the
project, or to `~/.claude/settings.json` for every project:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "java -jar /path/to/secret-scanner-cli.jar --agent-hook claude-code --expect-sha256 <hex>"
          }
        ]
      }
    ]
  }
}
```

`--self-sha256` prints the value for `--expect-sha256`, which makes the hook
refuse any other file at that path. With a native executable, the command is
its path. On Windows, write the path with `/`. Claude Code gives the agent the
hook's message as the reason for the block:

```text
secret-scanner-cli: this change to src/config.py was blocked before it reached the disk. It adds 1 secret:

  line 4:8  AWS_ACCESS_KEY (high)  AKIA...P8WZ

AWS_ACCESS_KEY: An AWS access key ID, usually stored next to its secret access key.
  Risk: Anyone who can read this file can act as you, or as your app, in AWS until the credential is revoked.
  If this value is real, it has already passed through this conversation: tell the user, so they can decide whether to revoke or rotate it (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html). java -jar /path/to/secret-scanner-cli.jar --explain AWS_ACCESS_KEY lists every step.

To go on:
  1. Do not write the value into any file. Write the code so it reads the value at run time from an environment variable (process.env.NAME, os.environ["NAME"], System.getenv("NAME"), ${NAME}) or from a secret manager.
  2. The real value goes in a file Git ignores, such as .env listed in .gitignore, or in the secret manager, and the user puts it there: this check blocks it in any file you write, .env included.

Not a secret? Use an obvious placeholder (REPLACE_ME, ${API_KEY}), or ask the user to add the path to .scannerignore.
```

How the hook behaves:

- **Only what the call adds is blocked.** It scans the file as it would be
  after the call, and a value already in that file does not count. A key
  written in two edits is caught when the second one completes it. An edit to
  a file that already holds a secret is not stopped for that old secret; the
  commit hook and the GitHub Action still report it.
- **By default it blocks on exact formats**, like the commit hook. `--fail-on`,
  `failOn`, `.scannerignore` and the rest of the configuration are read from the
  session's working directory. Exclusions never apply to a file outside it.
- **It fails closed.** Input it cannot read, an invalid configuration and
  content over `--max-file-size` block the call with a message that says why,
  so padding a file past the limit is no way around the check.
- **Other tools pass unchecked.** A shell command (`echo ... > .env`) writes a
  file without `Write` or `Edit`; the commit hook and the Action cover that.
- **It is not a sandbox.** Once an agent has read a secret (a `.env` file, a
  pasted key), the value is in its context, and the masked message does not take
  it out. An agent can also change `.scannerignore`, the configuration or the
  hook settings themselves; Claude Code's permission rules are where to stop
  that.
- **Each call starts the tool once.** With the jar, a call took about half a
  second on my Windows machine. If a hook does not answer within Claude Code's
  timeout, the call goes ahead.
- `--lang es` writes the message in Spanish. For now it reads Claude Code's
  input only.

## Let a coding agent check its own changes (MCP)

Since 0.5.0.

The hook above works in Claude Code only, and only on the file tools. `--mcp`
works with any agent that speaks the Model Context Protocol: it runs a local
server on stdin and stdout that the agent calls to check what it changed before
it reports a task as done. Nothing leaves your machine. It has two tools:

- `scan_changes` checks the files that differ from the last commit (modified,
  added, and untracked files that Git does not ignore) and returns the secrets
  they add: file, line, rule, severity, the masked value, whether it blocks at
  the `--fail-on` level, and how to fix it. A secret that is already in the last
  commit of the same file is counted, not listed; the commit hook and the Action
  still report it. Its `path` argument narrows the scan to a folder or a file.
- `explain_rule` gives what a rule finds, the risk and the steps to revoke or
  rotate the credential.

The server serves the Git repository of the folder it starts in, or of the
folder given after `--mcp`. Give the client the project's own configuration:

**Claude Code**: `.mcp.json` at the project root

```json
{
  "mcpServers": {
    "secret-scanner": {
      "type": "stdio",
      "command": "java",
      "args": ["-jar", "/path/to/secret-scanner-cli.jar", "--mcp", "--expect-sha256", "<hex>"]
    }
  }
}
```

**Codex**: `.codex/config.toml` in the project (Codex reads it in trusted
projects only)

```toml
[mcp_servers.secret-scanner]
command = "java"
args = ["-jar", "/path/to/secret-scanner-cli.jar", "--mcp"]
```

**Cursor**: `.cursor/mcp.json` in the project; Cursor replaces
`${workspaceFolder}` with the project folder

```json
{
  "mcpServers": {
    "secret-scanner": {
      "type": "stdio",
      "command": "java",
      "args": ["-jar", "/path/to/secret-scanner-cli.jar", "--mcp", "${workspaceFolder}"]
    }
  }
}
```

With a native executable, `command` is its path and `args` starts at `--mcp`.
I checked the Claude Code configuration end to end with Claude Code 2.1.337;
the Codex and Cursor ones follow their documentation. When a change adds a key,
the agent gets this (shortened):

```json
{
  "summary": {"scannedFiles": 1, "newFindings": 1, "blocking": 1, "failOn": "high",
              "message": "1 new secret(s) in the changed files, 1 blocking at the configured level."},
  "findings": [{"file": "src/config.py", "line": 4, "column": 22, "rule": "AWS_ACCESS_KEY",
                "severity": "high", "masked": "AKIA...P8WZ", "blocking": true, "tags": []}],
  "rules": {"AWS_ACCESS_KEY": {"title": "An AWS access key ID, usually stored next to its secret access key", "...": "..."}},
  "howToFix": ["Do not write the value into any file. Write the code so it reads the value at run time from an environment variable ...", "..."]
}
```

How the server behaves:

- **It reads only the repository it serves.** A `path` that is absolute or
  climbs out with `..` is refused, and a file reached through a folder link (a
  symlink, or a junction on Windows) is skipped, not read.
- **By default a finding blocks at `high`**, the exact formats, like the hooks.
  Findings below that level are still listed, with `blocking` false.
  `--fail-on`, `--no-fail`, `failOn`, `.scannerignore` and the rest of the
  configuration come from the repository root and are read again on each call,
  so a fix applies without a restart.
- **It fails fast.** Outside a Git working tree, or with an invalid
  configuration, it exits 2 before it answers anything, with the reason on
  stderr. A configuration broken during a session makes that call a tool error.
- **Values are only ever masked.** `--reveal` is refused, and so is any option
  that would not change a scan.
- **It is read-only and not a gate.** It never writes, and the agent decides
  when to call it; the server's instructions ask it to call `scan_changes`
  before it finishes. The hook, the commit hook and the Action are what stop a
  secret whether or not the agent asks.
- **Limits:** the first 10,000 changed files, 50 findings listed by default
  (`--max-findings`), and messages up to 4 MB. It speaks MCP 2026-07-28 and the
  earlier 2025-11-25 and 2025-06-18.
- `--lang es` writes the summary, the fixes and the rule texts in Spanish.

## Configuration and exclusions

An optional `.secret-scanner.json` in the directory the scan runs from (or the
file given with `--config`) holds the project's settings, so CI and local runs
use the same ones:

```json
{
  "exclude": ["tests/fixtures/", "*.snap.json"],
  "disableRules": ["GOOGLE_API_KEY"],
  "failOn": "high",
  "maxFileSizeMb": 10,
  "maxFindings": 200,
  "followExternalLinks": false
}
```

Every key is optional. An unknown key, a value of the wrong type or an unknown
rule id is an error that names it (exit 2), never a setting quietly ignored.
Command-line flags win over the file. I kept the file JSON only: YAML would need
a parser dependency, and the tool ships as one jar with no dependencies.

Exclusion patterns come from `.scannerignore` (next to the configuration file),
the configuration's `exclude` list and `--exclude`. They follow a subset of
`.gitignore`: `*`, `?` and `**`; a leading or middle `/` anchors the pattern to
the top, a trailing `/` matches directories only, `#` starts a comment. They are
matched against the paths the report shows. Negation (`!pattern`) is rejected
with an error instead of being ignored. A file you name on the command line is
always scanned.

`--dry-run` checks all of this (flags, configuration, patterns, paths and
`--out`), counts the files a scan would read, and exits without reading them.

### Reducing false positives without losing coverage

1. **Start with `--fail-on high`.** Exact formats are almost never wrong; the
   name + entropy rule is the one that needs tuning. Fail the build on high
   findings first, read the medium ones in the report, then move to `all`.
2. **Exclude by path, not by rule.** `tests/fixtures/` in `.scannerignore` keeps
   every rule active everywhere else. Disabling a rule turns it off for the
   whole repository.
3. **Use placeholders that look like placeholders.** `changeme`, `<YOUR_API_KEY>`,
   `${API_KEY}`, `REPLACE_ME` or a token body of `X` characters are not reported.
   AWS's documentation example key (ending in `EXAMPLE`) is not reported either.
4. **Keep templates as templates.** In `*.example`, `*.sample` and `*.template`
   files only exact formats are checked.
5. **Read the `test-or-example` tag.** It tells you where to look first; it does
   not hide anything.

## GitHub Action

This repository is itself a composite GitHub Action.

### Report to Code Scanning, fail on any finding

```yaml
name: Secret scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # only needed while upload-sarif stays 'true'

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
      - uses: GapHunterLabs/secret-scanner-cli@v0.6.1
        with:
          path: '.'
```

### Gradual adoption: fail only on exact formats, report the rest

In the workflow above, replace the `GapHunterLabs/secret-scanner-cli` step with
this one:

```yaml
- uses: GapHunterLabs/secret-scanner-cli@v0.6.1
  with:
    fail-on: 'high'
    config: '.secret-scanner.json'
```

### Report only, no Code Scanning (private repository without Advanced Security)

In the workflow above, remove `security-events: write` from `permissions`, and
replace the `GapHunterLabs/secret-scanner-cli` step with this one:

```yaml
- uses: GapHunterLabs/secret-scanner-cli@v0.6.1
  with:
    fail-on-find: 'false'
    upload-sarif: 'false'
```

### Code Scanning on pull requests quotes the whole line

When the SARIF report is uploaded from a pull request, Code Scanning can add its
own review comment on a finding in a changed line, signed
`github-advanced-security[bot]`. GitHub writes that comment, not this action,
and it quotes the diff line, so the whole value is in it and in the notification
email GitHub sends about it. My reports mask the value; that quote does not. The line is already in the pull request's diff; the email
puts one more copy of it in each inbox.

To keep the masked report on pull requests and send results to Code Scanning
from pushes to the default branch only, use this trigger and these inputs (the
setup I tested):

```yaml
on:
  push:
    branches: [main]
  pull_request:
```

```yaml
- uses: GapHunterLabs/secret-scanner-cli@v0.6.1
  with:
    pr-comment: 'true'
    upload-sarif: ${{ github.event_name != 'pull_request' }}
```

The pull request still fails the check, and the comment and the job summary
still list the findings. It loses the Code Scanning alert and the note on the
line; the push to `main` still uploads the report.

### The job summary

Since 0.5.0.

Each run adds a report in plain language to the job's summary page, so whoever
opens the run sees the result without reading the log or having Code Scanning:
a red, yellow or green status, the counts by severity, what to rotate first
with the provider's revocation page, and the findings with masked values only
(the `--format markdown` report). It is written before the step fails, so it is
there on a failed run too, and it uses no token and no extra permission.
`lang: 'es'` writes it in Spanish, and
`job-summary: 'false'` leaves it out.

### A comment on the pull request

Since 0.5.0.

With `pr-comment: 'true'`, the action keeps one comment on the pull request with
the same report and edits it on every push, so whoever reviews the change sees
it in the conversation. When the findings are gone, the comment turns green; a
pull request that never had a finding gets no comment. The job needs one more
permission:

```yaml
permissions:
  contents: read
  pull-requests: write
```

and the action step one more input:

```yaml
  with:
    pr-comment: 'true'
```

What it does in the cases that usually go wrong:

- On a pull request from a fork or from Dependabot, the workflow's token can
  only read, so there is no comment: a notice says so, and the job summary
  still has the report.
- A comment GitHub refuses (no permission, an error, no answer in 30 seconds)
  is a warning, never a failed step. The comment is written after a failed scan
  too.
- On a public repository the comment is public, like the job summary: masked
  values and file names only. Code Scanning's own comment on the line is not
  masked: see
  [Code Scanning on pull requests quotes the whole line](#code-scanning-on-pull-requests-quotes-the-whole-line).
- Each scan path gets its own comment, so two uses of the action with different
  paths do not overwrite each other. The action edits only a comment it wrote
  itself (`github-actions[bot]`).
- It lists 50 findings at most, or 10 when long file names would not fit in
  one comment; the job summary and the SARIF report list the rest.

Inputs: `path` (default `.`), `fail-on-find` (default `true`), `fail-on`
(`all`, `medium`, `high` or `none`; default `all`), `config` (default: the
repository's `.secret-scanner.json` when present), `max-file-size` (megabytes;
default 25), `upload-sarif` (default `true`, via
`github/codeql-action/upload-sarif`, which needs `security-events: write` and
Code Scanning on the repo; public repos have it free, private repos need GitHub
Advanced Security), `job-summary` (default `true`), `lang` (`en` or `es`;
default `en`) and `pr-comment` (default `false`). Outputs: `finding-count`,
`sarif-file`, `summary-file` (the Markdown report, empty when `job-summary` is
`false`), `comment-file` (the text of the comment, empty when `pr-comment` is
`false`) and `comment-url` (the comment this run posted or edited, empty when
it did not post one).

How I hardened the action:

- Every input reaches the script through an environment variable, never through
  `${{ }}` inside the script text, and each one is checked before use, so a path
  like `repo$(touch x)` is just a path that does not exist.
- I pin third-party actions to a full commit SHA, not a tag.
- Workflow commands are switched off (`::stop-commands::`) around everything the
  tool prints, so a committed file named `::error::...` cannot inject one, and
  they come back on every exit path.
- Paths in the SARIF report are relative to the repository root (`path: src`
  reports `src/Config.kt`); no absolute path is ever written.
- For the pull request comment, the token reaches `curl` on its standard input,
  never on its command line, and no answer from GitHub is printed. A comment
  address goes to the step outputs only when it is a plain `https` address,
  with no space and no line break.

To check that the jar you run is the one you expect, pin its SHA-256 in the
workflow: `java -jar secret-scanner-cli-0.6.1.jar --expect-sha256 <hex> .`
refuses to scan (exit 2) on any other artifact. `--self-sha256` prints it, and
the JSON and SARIF reports record it.

**How the action gets the tool:** used at a release tag (`@v0.3.1` or later),
it downloads the jar attached to that GitHub Release and checks it against the
SHA-256 stored in this repository (`checksums/`); a file that does not match stops
the step, with no fallback. Used at a branch, a commit SHA or an older tag, or when
the download fails, it builds from source with Gradle. The `self-scan` job in this
repository's CI runs the action on every push to `main`; it finds nothing and does
not upload, so the SARIF upload and a run that fails on findings have not run live yet.

How I test the tool, including the negative, mutation and stress checks, is in
[docs/TESTING.md](docs/TESTING.md).

## Links that leave the scanned folder

A symlink or Windows junction whose real path is outside the folder you scan is
not followed: a link committed in a pull request (to `/etc`, or to a home
directory) would otherwise make a CI scan read files that are not part of the
repository. Links left out are listed on stderr by their path inside the tree,
never by their target, in one line with the first five and a count of the rest
(`--verbose` lists all of them). `--follow-external-links` follows them.

## What this tool is not

It's a coarse, regex-based scanner, not a real per-language parser.
Known blind spots: multi-line string values aren't matched, and a
value split across string concatenation (`"AKIA" + "IOSF..."`) won't
be caught either (the same is true of the IntelliJ plugin's
PSI-based version: concatenation defeats both).
I built it to catch the common, careless case cheaply, not to replace
a dedicated secret-scanning product for anything security-critical.

## Privacy

See [PRIVACY.md](PRIVACY.md). Short version: this tool makes zero
network calls, reads only the files you point it at, and sends
nothing anywhere.

## Support this project

If this tool saved you time, a star on GitHub helps other developers find it: https://github.com/GapHunterLabs/secret-scanner-cli

If you want to help keep it free and maintained, you can buy me a coffee:

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-ffdd00?style=flat&logo=buy-me-a-coffee&logoColor=black)](https://www.buymeacoffee.com/gaphunterl1)

## License

Apache License 2.0. See [LICENSE](LICENSE).
