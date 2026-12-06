package dev.gaphunter.scannercli

/**
 * The name + entropy check, in the strict form api-security-companion uses for
 * configuration files (`detect/ConfigSecretScanner.kt`), applied here to every
 * file: a CI gate pays for each false positive with a failed build, and the
 * loose form (any key that merely CONTAINS `token` or `secret`) reported
 * hundreds of findings on ordinary source trees.
 *
 * A value is reported only when all of these hold:
 *  - the key names a credential: its LAST word is the credential noun
 *    (`api_token`, `client_secret`, `DB_PASSWORD` yes; `token_url`,
 *    `secretName`, `passwordPolicy` no, those are settings ABOUT a secret);
 *  - the value is not a reference to something defined elsewhere
 *    (`${VAR}`, `$VAR`, `%VAR%`, `{{ var }}`, `<placeholder>`, `env:VAR`,
 *    `#/components/...`), nor code that reads a variable (`ENV['X']`,
 *    `os.getenv("X")`, `process.env.X`);
 *  - it is not a made-up value spelled out in short words (`room-token-123`);
 *  - it is one token, not a sentence, a path or a URL without credentials,
 *    and not a slug like `authorization-code-grant`;
 *  - it mixes at least two character classes and passes the length and
 *    entropy check of [SecretDetector.looksLikeARealSecret].
 */
object CredentialHeuristic {

    /**
     * A value that names something defined elsewhere. Since 0.4.2 also: GitHub's `${{ secrets.X }}`, a `$$VAR`
     * escaped for Compose or Make, a `{name}` path or template parameter, and an OpenAPI/JSON Schema pointer
     * (`#/components/schemas/Token`), which made the false positives in OpenAPI files.
     */
    private val REFERENCE = Regex(
        """^\s*(\$\{\{.*}}|\$\{[^}]*}|\$\$?[A-Za-z_][A-Za-z0-9_]*|%[^%]+%|\{\{.*}}|\{[A-Za-z_][\w.-]*}|<[^>]*>|env:[A-Za-z_]\w*)\s*$"""
    )

    /**
     * The two shapes below repeat a group, and Java runs a repeated group recursively (one stack frame per
     * repetition): a 1 MB `a.a.a...` value overflowed the stack (found by the stress suite). A real pointer or
     * variable read is short, so they are tried only up to this length.
     */
    internal const val MAX_STRUCTURED_REFERENCE = 512

    private val SCHEMA_POINTER = Regex("""^\s*#/[\w.~%$-]+(?:/[\w.~%$-]+)*\s*$""")

    /**
     * Code that reads a variable, as configuration files embed it (a `run:` script in a workflow, a code sample in
     * an OpenAPI description): `ENV['API_TOKEN']`, `os.environ["SECRET"]`, `os.getenv("KEY", None)`,
     * `System.getenv("TOKEN")`, `std::env::var("TOKEN")`, `process.env.API_KEY`. The name read is always quoted and
     * is a plain identifier, so a real secret that happens to hold a bracket or a parenthesis does not match.
     * On two public repositories this shape made 127 of 223 name + entropy findings.
     */
    private val VARIABLE_READ = Regex(
        """^[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*)*\s*(?:\[\s*(['"])[A-Za-z_][\w.-]*\1\s*]|\(\s*(['"])[A-Za-z_][\w.-]*\2\s*(?:,[^)]*)?\))[,;]?$"""
    )
    private val ENV_MEMBER = Regex("""^(?:process\.env|import\.meta\.env|Deno\.env)\.[A-Za-z_]\w*[,;]?$""")

    fun isVariableRead(value: String): Boolean =
        value.length <= MAX_STRUCTURED_REFERENCE && (VARIABLE_READ.matches(value) || ENV_MEMBER.matches(value))

    /**
     * Words that a made-up value spells out (`room-token-123`, `discord-v1-bot-token`, `MTIzNDU2.fake.hmac`,
     * `sk-my-secret-api-key-12345`). Password words are left out on purpose: a password a person chose can read
     * `Summer-Password-2024` and still be the real one.
     */
    private val SPELLED_OUT_WORDS = setOf(
        "token", "secret", "key", "apikey", "credential", "credentials",
        "test", "fake", "dummy", "example", "sample", "mock", "placeholder", "redacted", "leaked", "changeme",
    )

    /** Longest part, between `-`, `_` or `.`, that a spelled-out value may have. A generated part is longer. */
    internal const val SPELLED_OUT_MAX_PART = 10

    /**
     * True for a value made only of short alphanumeric parts, one of them a word from [SPELLED_OUT_WORDS]: a value
     * someone typed to stand for a secret in a test or a sample. A generated token has a long random part
     * (`secret_` + 43 characters for Notion, `sk_test_` + 24 for Stripe), so it is still reported.
     */
    internal fun isSpelledOut(value: String): Boolean {
        val parts = value.split('-', '_', '.')
        if (parts.size < 2) return false
        if (parts.any { it.isEmpty() || it.length > SPELLED_OUT_MAX_PART || !it.all { c -> c.isLetterOrDigit() && c.code < 128 } }) return false
        return parts.any { it.lowercase() in SPELLED_OUT_WORDS }
    }

    private val AUTH_SCHEME_PREFIX = Regex("""^(Bearer|Basic|Token)\s+""", RegexOption.IGNORE_CASE)

    /** `--api-key=VALUE` / `-p=VALUE` command-line arguments, as CI and MCP configs pass them. */
    private val FLAG_ASSIGNMENT = Regex("""^--?([A-Za-z][A-Za-z0-9_.-]*)=(.+)$""", RegexOption.DOT_MATCHES_ALL)

    private val USERINFO_IN_URL = Regex("""://[^/@\s]+:[^/@\s]+@""")

    /**
     * `authorization-code-grant`, `GITHUB_TOKEN_NAME`: words of one letter case
     * joined by single `_`, `.` or `-`, at least two words. Letters only:
     * `acme_deploy_9f8e7d6c5b4a3210` is not a slug (a digit run is what a
     * generated key looks like). A loop, not the plugin's `[a-z]+([_.-][a-z]+)+`:
     * Java runs a repeated group recursively, one stack frame per word, and a
     * 1 MB value like `a.a.a...` overflowed the stack (found by the stress suite).
     */
    internal fun isSlug(value: String): Boolean {
        if (value.isEmpty()) return false
        val lower = value[0] in 'a'..'z'
        if (!lower && value[0] !in 'A'..'Z') return false
        var separators = 0
        var previousWasSeparator = false
        for (c in value) {
            when {
                c == '_' || c == '.' || c == '-' -> {
                    if (previousWasSeparator) return false
                    previousWasSeparator = true
                    separators++
                }
                (lower && c in 'a'..'z') || (!lower && c in 'A'..'Z') -> previousWasSeparator = false
                else -> return false
            }
        }
        return separators > 0 && !previousWasSeparator
    }

    private val GENERATED_FILE_NAMES = setOf(
        "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "composer.lock", "pubspec.lock",
        "google-services.json",
    )

    private val TEMPLATE_MARKERS = listOf(".example", ".sample", ".template", ".dist", ".tpl", ".tmpl")

    /** Sample/template files and lock files hold placeholders or hashes by design. */
    fun isTemplateOrGeneratedFile(fileName: String): Boolean {
        val name = fileName.lowercase()
        if (name in GENERATED_FILE_NAMES) return true
        return TEMPLATE_MARKERS.any { name.endsWith(it) || name.contains("$it.") }
    }

    fun isReference(value: String): Boolean =
        REFERENCE.matches(value) || (value.length <= MAX_STRUCTURED_REFERENCE && SCHEMA_POINTER.matches(value))

    /**
     * True for a key that names a credential: its last word, once environment and
     * numbering suffixes are dropped (`API_KEY_1`, `DB_PASSWORD_PROD`, `apiKeyV2`), is
     * the credential noun, whatever the naming convention. See [KeyName].
     */
    fun isCredentialKey(key: String): Boolean = KeyName.isCredentialKey(key.trim())

    /** The credential's key when [value] assigned to [key] looks like a real credential, else null. */
    fun credentialName(key: String, value: String): String? = credential(key, value)?.first

    /**
     * The credential's key and the secret itself (without a `Bearer ` scheme or a
     * `--flag=` prefix) when [value] assigned to [key] looks like a real credential.
     * A `--flag=VALUE` value is judged by its own flag name.
     */
    fun credential(key: String, value: String): Pair<String, String>? {
        if (value.isBlank() || isReference(value)) return null
        var name = key
        var core = value.trim()
        FLAG_ASSIGNMENT.matchEntire(core)?.let { match ->
            name = match.groupValues[1]
            core = match.groupValues[2]
        }
        core = core.replace(AUTH_SCHEME_PREFIX, "")
        if (!isCredentialKey(name)) return null
        if (isReference(core) || !looksLikeACredentialValue(core)) return null
        if (!SecretDetector.looksLikeARealSecret(core)) return null
        return name to core
    }

    /** A credential value is one token, not a sentence, path or URL, and mixes character classes. */
    private fun looksLikeACredentialValue(value: String): Boolean {
        if (value.any { it.isWhitespace() }) return false
        if (value.startsWith("/") || value.startsWith("./") || value.startsWith("~") || value.contains('\\')) return false
        if (value.contains("://") && !USERINFO_IN_URL.containsMatchIn(value)) return false
        // A trailing `,` or `;` ends an argument or a statement: `client_secret=consumer_secret,` passes a variable.
        if (isSlug(value) || isSlug(value.trimEnd(',', ';'))) return false
        if (isVariableRead(value) || isSpelledOut(value)) return false
        val classes = listOf(
            value.any { it.isLowerCase() }, value.any { it.isUpperCase() },
            value.any { it.isDigit() }, value.any { !it.isLetterOrDigit() },
        ).count { it }
        return classes >= 2
    }

    /**
     * An unquoted value as `.env` files write it: one pair of quotes stripped,
     * or a trailing ` # comment` cut off. Returns the value and its offset in [rest].
     */
    fun unquote(rest: String): Pair<String, Int> {
        val trimmed = rest.trimStart()
        val lead = rest.length - trimmed.length
        if (trimmed.length >= 2 && (trimmed[0] == '"' || trimmed[0] == '\'')) {
            val close = trimmed.indexOf(trimmed[0], 1)
            if (close > 0) return trimmed.substring(1, close) to (lead + 1)
        }
        val commentAt = INLINE_COMMENT.find(trimmed)?.range?.first ?: trimmed.length
        return trimmed.substring(0, commentAt).trimEnd() to lead
    }

    private val INLINE_COMMENT = Regex("""\s#""")
}
