package dev.gaphunter.scannercli

/** Language of the guided messages (`--explain`, `--staged`). */
enum class Lang(val code: String) {
    EN("en"), ES("es");

    companion object {
        fun parse(code: String): Lang? = entries.firstOrNull { it.code == code }
    }
}

/**
 * How to fix one finding, in plain words: what was found, why it matters, and
 * the steps in order. [docsUrl] is the provider's own page on revoking or
 * rotating that credential; null when there is no provider (a private key, a
 * JWT, a password hash, a value the name + entropy check found).
 */
internal data class Remediation(val title: String, val what: String, val risk: String, val steps: List<String>, val docsUrl: String?)

/**
 * The remediation of every rule [SecretDetector] can report, in English and
 * Spanish. Each provider link was opened on 2026-12-03: the page answered 200
 * and its text covers revoking, deleting or rotating that credential (or, for
 * an account page, it is the page that lists the keys).
 */
internal object RemediationCatalog {

    /** The shape of the fix. The risk and the steps are written once per shape, not once per rule. */
    private enum class Shape { REVOCABLE, WEBHOOK, KEY_FILE, JWT, HASH, GOOGLE, GENERIC }

    private class Entry(val provider: String, val shape: Shape, val whatEn: String, val whatEs: String, val url: String? = null)

    private const val FIREBASE_KEYS = "https://firebase.google.com/docs/projects/api-keys"

    private val ENTRIES: Map<String, Entry> = linkedMapOf(
        "AWS_ACCESS_KEY" to Entry("AWS", Shape.REVOCABLE,
            "an AWS access key ID, usually stored next to its secret access key",
            "un ID de clave de acceso de AWS, que suele estar junto a su clave secreta",
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"),
        "GITHUB_TOKEN" to Entry("GitHub", Shape.REVOCABLE,
            "a GitHub token (personal access, OAuth or app token)",
            "un token de GitHub (de acceso personal, de OAuth o de una app)",
            "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation"),
        "SLACK_TOKEN" to Entry("Slack", Shape.REVOCABLE,
            "a Slack API token",
            "un token de la API de Slack",
            "https://docs.slack.dev/reference/methods/auth.revoke"),
        "JWT" to Entry("", Shape.JWT,
            "a JSON Web Token (JWT), a signed login or access token",
            "un JSON Web Token (JWT), un token firmado de inicio de sesión o de acceso"),
        "PRIVATE_KEY" to Entry("", Shape.KEY_FILE,
            "a private key (PEM or PGP)",
            "una clave privada (PEM o PGP)"),
        "STRIPE_KEY" to Entry("Stripe", Shape.REVOCABLE,
            "a Stripe secret or restricted API key",
            "una clave de API secreta o restringida de Stripe",
            "https://docs.stripe.com/keys"),
        "OPENAI_API_KEY" to Entry("OpenAI", Shape.REVOCABLE,
            "an OpenAI API key",
            "una clave de API de OpenAI",
            "https://platform.openai.com/api-keys"),
        "ANTHROPIC_API_KEY" to Entry("Anthropic", Shape.REVOCABLE,
            "an Anthropic API key",
            "una clave de API de Anthropic",
            "https://platform.claude.com/keys/api-keys"),
        "HUGGINGFACE_TOKEN" to Entry("Hugging Face", Shape.REVOCABLE,
            "a Hugging Face access token",
            "un token de acceso de Hugging Face",
            "https://huggingface.co/docs/hub/security-tokens"),
        "GROQ_API_KEY" to Entry("Groq", Shape.REVOCABLE,
            "a Groq API key",
            "una clave de API de Groq",
            "https://console.groq.com/keys"),
        "PERPLEXITY_API_KEY" to Entry("Perplexity", Shape.REVOCABLE,
            "a Perplexity API key",
            "una clave de API de Perplexity",
            "https://docs.perplexity.ai/docs/admin/api-key-management"),
        "GOOGLE_API_KEY" to Entry("Google Cloud", Shape.GOOGLE,
            "a Google API key",
            "una clave de API de Google",
            "https://docs.cloud.google.com/docs/authentication/api-keys"),
        "GITHUB_FINE_GRAINED_TOKEN" to Entry("GitHub", Shape.REVOCABLE,
            "a GitHub fine-grained personal access token",
            "un token de acceso personal de GitHub con permisos detallados",
            "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens"),
        "GITLAB_TOKEN" to Entry("GitLab", Shape.REVOCABLE,
            "a GitLab personal access token",
            "un token de acceso personal de GitLab",
            "https://docs.gitlab.com/user/profile/personal_access_tokens/"),
        "NPM_TOKEN" to Entry("npm", Shape.REVOCABLE,
            "an npm access token",
            "un token de acceso de npm",
            "https://docs.npmjs.com/revoking-access-tokens"),
        "PYPI_TOKEN" to Entry("PyPI", Shape.REVOCABLE,
            "a PyPI upload token",
            "un token de publicación de PyPI",
            "https://pypi.org/manage/account/"),
        "SENDGRID_API_KEY" to Entry("SendGrid", Shape.REVOCABLE,
            "a SendGrid API key",
            "una clave de API de SendGrid",
            "https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys"),
        "SHOPIFY_TOKEN" to Entry("Shopify", Shape.REVOCABLE,
            "a Shopify access token",
            "un token de acceso de Shopify",
            "https://shopify.dev/docs/apps/build/authentication-authorization/legacy/admin-custom-apps"),
        "DIGITALOCEAN_TOKEN" to Entry("DigitalOcean", Shape.REVOCABLE,
            "a DigitalOcean personal access token",
            "un token de acceso personal de DigitalOcean",
            "https://docs.digitalocean.com/reference/api/create-personal-access-token/"),
        "DATABRICKS_TOKEN" to Entry("Databricks", Shape.REVOCABLE,
            "a Databricks access token",
            "un token de acceso de Databricks",
            "https://docs.databricks.com/aws/en/dev-tools/auth/pat"),
        "VAULT_TOKEN" to Entry("HashiCorp Vault", Shape.REVOCABLE,
            "a HashiCorp Vault service token",
            "un token de servicio de HashiCorp Vault",
            "https://developer.hashicorp.com/vault/docs/commands/token/revoke"),
        "SLACK_WEBHOOK" to Entry("Slack", Shape.WEBHOOK,
            "a Slack incoming-webhook URL",
            "una URL de webhook entrante de Slack",
            "https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks"),
        "ATLASSIAN_API_TOKEN" to Entry("Atlassian", Shape.REVOCABLE,
            "an Atlassian API token (Jira, Confluence)",
            "un token de API de Atlassian (Jira, Confluence)",
            "https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/"),
        "DOPPLER_TOKEN" to Entry("Doppler", Shape.REVOCABLE,
            "a Doppler personal token",
            "un token personal de Doppler",
            "https://docs.doppler.com/reference/auth-token-formats"),
        "AGE_SECRET_KEY" to Entry("", Shape.KEY_FILE,
            "an age encryption secret key",
            "una clave secreta de cifrado de age"),
        "LINEAR_API_KEY" to Entry("Linear", Shape.REVOCABLE,
            "a Linear API key",
            "una clave de API de Linear",
            "https://linear.app/docs/api-and-webhooks"),
        "POSTMAN_API_KEY" to Entry("Postman", Shape.REVOCABLE,
            "a Postman API key",
            "una clave de API de Postman",
            "https://learning.postman.com/docs/reference/postman-api/authentication/"),
        "GRAFANA_SERVICE_ACCOUNT_TOKEN" to Entry("Grafana", Shape.REVOCABLE,
            "a Grafana service account token",
            "un token de cuenta de servicio de Grafana",
            "https://grafana.com/docs/grafana/latest/administration/service-accounts/"),
        "SQUARE_ACCESS_TOKEN" to Entry("Square", Shape.REVOCABLE,
            "a Square access token",
            "un token de acceso de Square",
            "https://developer.squareup.com/docs/build-basics/access-tokens"),
        "PUTTY_PRIVATE_KEY" to Entry("", Shape.KEY_FILE,
            "a PuTTY private key file",
            "un archivo de clave privada de PuTTY"),
        "AZURE_STORAGE_KEY" to Entry("Azure Storage", Shape.REVOCABLE,
            "an Azure Storage account key inside a connection string",
            "una clave de cuenta de Azure Storage dentro de una cadena de conexión",
            "https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage"),
        "BCRYPT_HASH" to Entry("", Shape.HASH,
            "a bcrypt password hash",
            "un hash de contraseña bcrypt"),
        SecretDetector.GENERIC_KIND to Entry("", Shape.GENERIC,
            "a value that looks like a real password or key, assigned to a name such as password, token or secret",
            "un valor que parece una contraseña o clave real, asignado a un nombre como password, token o secret"),
    )

    /** Every rule with a remediation, in the detector's order. */
    val RULE_IDS: List<String> get() = ENTRIES.keys.toList()

    fun of(rule: String, lang: Lang): Remediation? {
        val e = ENTRIES[rule] ?: return null
        val what = if (lang == Lang.EN) e.whatEn else e.whatEs
        val title = what.replaceFirstChar { it.uppercase() }
        return when (lang) {
            Lang.EN -> english(e, title)
            Lang.ES -> spanish(e, title)
        }
    }

    /** The provider whose page [Remediation.docsUrl] is (AWS, GitHub, Slack); null for a rule with no provider. */
    fun provider(rule: String): String? = ENTRIES[rule]?.provider?.takeIf { it.isNotEmpty() }

    /** The part of the "deleting it does not undo the leak" sentence that every step saying it shares. */
    private const val NOT_UNDONE_CORE_EN = "does not undo the leak: it stays in Git history and in every copy already pushed or shared."
    private const val NOT_UNDONE_CORE_ES = "no deshace la filtración: queda en el historial de Git y en cada copia que ya se subió o se compartió."
    private const val NOT_UNDONE_EN = "Deleting it from the file $NOT_UNDONE_CORE_EN"
    private const val NOT_UNDONE_ES = "Borrarla del archivo $NOT_UNDONE_CORE_ES"

    /** Whether the first step of [rule] already says that deleting the value from the file does not undo the leak. */
    fun firstStepCoversHistory(rule: String, lang: Lang): Boolean {
        val first = of(rule, lang)?.steps?.firstOrNull() ?: return false
        return first.contains(if (lang == Lang.EN) NOT_UNDONE_CORE_EN else NOT_UNDONE_CORE_ES)
    }

    private fun english(e: Entry, title: String): Remediation {
        val p = e.provider
        val notUndone = NOT_UNDONE_EN
        val keepOut = "Put the new value in an environment variable or a secret manager, not in the code, and keep files such as .env out of Git with .gitignore."
        return when (e.shape) {
            Shape.REVOCABLE -> Remediation(title, e.whatEn,
                "Anyone who can read this file can act as you, or as your app, in $p until the credential is revoked.",
                listOf(
                    "Revoke or rotate it in $p now. $notUndone",
                    "How to do it, from $p: ${e.url}",
                    keepOut,
                    "If the file was already pushed or shared, check $p's activity or usage logs for anything you don't recognize.",
                ), e.url)
            Shape.WEBHOOK -> Remediation(title, e.whatEn,
                "Anyone with this URL can post messages to the channel, with your app's name on them.",
                listOf(
                    "Remove this webhook in the Slack app's Incoming Webhooks settings and create a new one. $notUndone",
                    "How it works, from Slack: ${e.url}",
                    keepOut,
                    "If the file was already pushed or shared, check the channel for messages you didn't send.",
                ), e.url)
            Shape.KEY_FILE -> Remediation(title, e.whatEn,
                "Whoever has this key can sign in, sign or decrypt as its owner.",
                listOf(
                    "Treat the key as compromised and make a new one. $notUndone",
                    "Replace the old key everywhere it is trusted or used: servers (authorized_keys), Git hosting, certificates, and anything encrypted for it.",
                    "Keep private keys outside the repository, with permissions only for their owner.",
                ), null)
            Shape.JWT -> Remediation(title, e.whatEn,
                "Until it expires, whoever has this token may be able to use it as the account it was issued to.",
                listOf(
                    "If it is a real token, end that session or wait for it to expire. If it does not expire, rotate the key that signs these tokens.",
                    "Load tokens at run time and keep them short-lived; don't commit them.",
                    "If it is test data, make sure it was signed with a key used only for tests.",
                ), null)
            Shape.HASH -> Remediation(title, e.whatEn,
                "A bcrypt hash is not the password, but a weak password can be recovered from it offline.",
                listOf(
                    "If it belongs to a real account, have that password changed.",
                    "Keep password hashes in the database, not in code or configuration.",
                    "If it is test data, use a password that no real account uses.",
                ), null)
            Shape.GOOGLE -> Remediation(title, e.whatEn,
                "Some Google API keys are public by design (a Firebase web app's key). The risk is a key without restrictions: anyone can use it, and the bill is yours.",
                listOf(
                    "Check this key's restrictions in the Google Cloud console (APIs & Services, Credentials).",
                    "If it has no restrictions or was never meant to be public, regenerate it and restrict it to your app and the APIs it needs: ${e.url}",
                    "For a Firebase web key, read Firebase's guidance first: $FIREBASE_KEYS",
                ), e.url)
            Shape.GENERIC -> Remediation(title, e.whatEn,
                "If it is real, anyone who can read this file can use it.",
                listOf(
                    "Find out which system it belongs to (a database, an API, a service) and change it there. $notUndone",
                    keepOut,
                    "If it is a placeholder or test value, make it look like one (for example REPLACE_ME or \${API_KEY}), or add its path to .scannerignore.",
                ), null)
        }
    }

    private fun spanish(e: Entry, title: String): Remediation {
        val p = e.provider
        val notUndone = NOT_UNDONE_ES
        val keepOut = "Guarda el valor nuevo en una variable de entorno o en un gestor de secretos, no en el código, y deja archivos como .env fuera de Git con .gitignore."
        return when (e.shape) {
            Shape.REVOCABLE -> Remediation(title, e.whatEs,
                "Cualquiera que pueda leer este archivo puede actuar como tú, o como tu aplicación, en $p hasta que revoques la credencial.",
                listOf(
                    "Revócala o rótala ahora en $p. $notUndone",
                    "Cómo hacerlo, según $p: ${e.url}",
                    keepOut,
                    "Si el archivo ya se subió o se compartió, revisa los registros de actividad o de uso de $p por si hay algo que no reconoces.",
                ), e.url)
            Shape.WEBHOOK -> Remediation(title, e.whatEs,
                "Cualquiera que tenga esta URL puede publicar mensajes en el canal, con el nombre de tu aplicación.",
                listOf(
                    "Elimina este webhook en la configuración de Incoming Webhooks de la app de Slack y crea uno nuevo. $notUndone",
                    "Cómo funciona, según Slack: ${e.url}",
                    keepOut,
                    "Si el archivo ya se subió o se compartió, revisa el canal por si hay mensajes que no enviaste.",
                ), e.url)
            Shape.KEY_FILE -> Remediation(title, e.whatEs,
                "Quien tenga esta clave puede iniciar sesión, firmar o descifrar en nombre de su dueño.",
                listOf(
                    "Da la clave por comprometida y crea una nueva. $notUndone",
                    "Reemplaza la clave vieja en todos los lugares donde se confía en ella o se usa: servidores (authorized_keys), el servicio de Git, certificados y todo lo que esté cifrado para ella.",
                    "Guarda las claves privadas fuera del repositorio, con permisos solo para su dueño.",
                ), null)
            Shape.JWT -> Remediation(title, e.whatEs,
                "Hasta que venza, quien tenga este token puede usarlo como la cuenta para la que se emitió.",
                listOf(
                    "Si es un token real, cierra esa sesión o espera a que venza. Si no vence, rota la clave con la que se firman estos tokens.",
                    "Carga los tokens al ejecutar y dales una vida corta; no los subas al repositorio.",
                    "Si es un dato de prueba, asegúrate de que se firmó con una clave que solo se usa en pruebas.",
                ), null)
            Shape.HASH -> Remediation(title, e.whatEs,
                "Un hash bcrypt no es la contraseña, pero si la contraseña es débil se puede recuperar a partir de él sin conexión.",
                listOf(
                    "Si pertenece a una cuenta real, haz que se cambie esa contraseña.",
                    "Guarda los hashes de contraseñas en la base de datos, no en el código ni en la configuración.",
                    "Si es un dato de prueba, usa una contraseña que ninguna cuenta real use.",
                ), null)
            Shape.GOOGLE -> Remediation(title, e.whatEs,
                "Algunas claves de API de Google son públicas por diseño (la clave de una app web de Firebase). El riesgo es una clave sin restricciones: cualquiera puede usarla y la factura es tuya.",
                listOf(
                    "Revisa las restricciones de esta clave en la consola de Google Cloud (APIs y servicios, Credenciales).",
                    "Si no tiene restricciones o nunca debió ser pública, regénerala y limítala a tu aplicación y a las APIs que necesita: ${e.url}",
                    "Si es una clave web de Firebase, lee antes la guía de Firebase: $FIREBASE_KEYS",
                ), e.url)
            Shape.GENERIC -> Remediation(title, e.whatEs,
                "Si es real, cualquiera que pueda leer este archivo puede usarlo.",
                listOf(
                    "Averigua a qué sistema pertenece (una base de datos, una API, un servicio) y cámbialo allí. Borrarlo del archivo $NOT_UNDONE_CORE_ES",
                    keepOut,
                    "Si es un valor de ejemplo o de prueba, haz que lo parezca (por ejemplo REPLACE_ME o \${API_KEY}), o agrega su ruta a .scannerignore.",
                ), null)
        }
    }
}
