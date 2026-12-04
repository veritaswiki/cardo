package wiki.veritas.cardo

import android.content.Context
import android.system.Os
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.SecureRandom
import java.util.Properties

data class AndroidCardoPrefs(
    val port: Int = DEFAULT_PORT,
    val explicitProxyMode: Boolean = false,
    val externalProxyUrl: String = "",
    val tailnetSocksUrl: String = "",
    val autoStartOnBoot: Boolean = false
) {
    companion object {
        const val DEFAULT_PORT = 18088
    }
}

object CardoConfigManager {
    private const val MODE_DIR_0700 = 448 // 0700
    private const val MODE_FILE_0600 = 384 // 0600

    private val COMMON_PROXY_PORTS = intArrayOf(7890, 7891, 7897, 10808, 2080, 1080)
    private val ALLOWED_PROXY_SCHEMES = setOf("http", "https", "socks5", "socks5h")
    private val ALLOWED_PROXY_HOSTS = setOf("127.0.0.1", "localhost", "::1")

    fun configDir(context: Context): File = File(context.filesDir, "config")
    fun dataDir(context: Context): File = File(context.filesDir, "data")
    fun secretsDir(context: Context): File = File(context.filesDir, "secrets")
    fun configFile(context: Context): File = File(configDir(context), "cardo.yaml")
    private fun prefsFile(context: Context): File = File(configDir(context), "android_prefs.properties")
    private fun adminTokenFile(context: Context): File = File(secretsDir(context), "admin.token")
    private fun aiTokenFile(context: Context): File = File(secretsDir(context), "ai.token")

    fun ensureInitialized(context: Context): AndroidCardoPrefs {
        ensurePrivateDir(configDir(context))
        ensurePrivateDir(dataDir(context))
        ensurePrivateDir(secretsDir(context))

        ensureTokenFile(adminTokenFile(context))
        ensureTokenFile(aiTokenFile(context))

        val prefs = loadPrefs(context)
        if (!configFile(context).exists()) {
            writeCardoYaml(context, prefs)
        }
        return prefs
    }

    fun readAdminToken(context: Context): String {
        ensureInitialized(context)
        return adminTokenFile(context).readText(Charsets.UTF_8).trim()
    }

    fun readAiToken(context: Context): String {
        ensureInitialized(context)
        return aiTokenFile(context).readText(Charsets.UTF_8).trim()
    }

    fun loadPrefs(context: Context): AndroidCardoPrefs {
        val file = prefsFile(context)
        if (!file.exists()) {
            return AndroidCardoPrefs()
        }
        val props = Properties()
        try {
            FileInputStream(file).use { props.load(it) }
        } catch (_: Throwable) {
            return AndroidCardoPrefs()
        }
        val port = props.getProperty("port")?.toIntOrNull()?.takeIf { it in 1024..65535 }
            ?: AndroidCardoPrefs.DEFAULT_PORT
        return AndroidCardoPrefs(
            port = port,
            explicitProxyMode = props.getProperty("explicitProxyMode")?.toBoolean() ?: false,
            externalProxyUrl = props.getProperty("externalProxyUrl").orEmpty().trim(),
            tailnetSocksUrl = props.getProperty("tailnetSocksUrl").orEmpty().trim(),
            autoStartOnBoot = props.getProperty("autoStartOnBoot")?.toBoolean() ?: false
        )
    }

    fun savePrefsAndRegenerateConfig(context: Context, prefs: AndroidCardoPrefs): Result<AndroidCardoPrefs> {
        val extUrl = prefs.externalProxyUrl.trim()
        val tsUrl = prefs.tailnetSocksUrl.trim()

        if (prefs.explicitProxyMode && extUrl.isNotEmpty() && !isValidLoopbackProxyUrl(extUrl)) {
            return Result.failure(
                IllegalArgumentException("External proxy must be a loopback http/socks5h URL (e.g. socks5h://127.0.0.1:7890)")
            )
        }
        if (tsUrl.isNotEmpty() && !isValidLoopbackProxyUrl(tsUrl)) {
            return Result.failure(
                IllegalArgumentException("Tailnet SOCKS proxy must be a loopback socks5h URL (e.g. socks5h://127.0.0.1:1055)")
            )
        }

        val clean = prefs.copy(
            port = prefs.port.coerceIn(1024, 65535),
            externalProxyUrl = extUrl,
            tailnetSocksUrl = tsUrl
        )
        ensurePrivateDir(configDir(context))
        ensurePrivateDir(dataDir(context))
        ensurePrivateDir(secretsDir(context))
        ensureTokenFile(adminTokenFile(context))
        ensureTokenFile(aiTokenFile(context))

        val props = Properties().apply {
            setProperty("port", clean.port.toString())
            setProperty("explicitProxyMode", clean.explicitProxyMode.toString())
            setProperty("externalProxyUrl", clean.externalProxyUrl)
            setProperty("tailnetSocksUrl", clean.tailnetSocksUrl)
            setProperty("autoStartOnBoot", clean.autoStartOnBoot.toString())
        }
        val pf = prefsFile(context)
        FileOutputStream(pf).use { props.store(it, "Cardo Android loopback preferences") }
        chmodQuiet(pf, MODE_FILE_0600)

        writeCardoYaml(context, clean)
        return Result.success(clean)
    }

    fun isValidLoopbackProxyUrl(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return true
        return try {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase().orEmpty()
            val host = uri.host?.lowercase()?.removePrefix("[")?.removeSuffix("]").orEmpty()
            val port = uri.port
            scheme in ALLOWED_PROXY_SCHEMES && host in ALLOWED_PROXY_HOSTS && port in 1..65535
        } catch (_: Throwable) {
            false
        }
    }

    fun probeLocalProxyPorts(): List<Int> {
        val listening = mutableListOf<Int>()
        for (port in COMMON_PROXY_PORTS) {
            try {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress("127.0.0.1", port), 150)
                    listening.add(port)
                }
            } catch (_: Throwable) {
                // Not listening
            }
        }
        return listening
    }

    private fun writeCardoYaml(context: Context, prefs: AndroidCardoPrefs) {
        val dataPath = yamlQuote(dataDir(context).absolutePath)
        val adminTokenRef = yamlQuote("file:${adminTokenFile(context).absolutePath}")
        val port = prefs.port
        val pubkey = BuildConfig.CARDO_PUBLISHER_PUBKEY_HEX.trim()

        val sb = StringBuilder()
        sb.appendLine("# Managed by Cardo Android (Plan-2 loopback engine · zero VPN takeover)")
        sb.appendLine("version: 1")
        sb.appendLine()
        sb.appendLine("server:")
        sb.appendLine("  bind_host: \"127.0.0.1\"")
        sb.appendLine("  port: $port")
        sb.appendLine("  data_dir: $dataPath")
        sb.appendLine("  drain_timeout_secs: 10")
        sb.appendLine()
        sb.appendLine("outbound:")
        if (prefs.explicitProxyMode && prefs.externalProxyUrl.isNotEmpty()) {
            sb.appendLine("  external_proxy_url: ${yamlQuote(prefs.externalProxyUrl)}")
        }
        if (prefs.tailnetSocksUrl.isNotEmpty()) {
            sb.appendLine("  tailnet_socks_url: ${yamlQuote(prefs.tailnetSocksUrl)}")
        }
        sb.appendLine("  tailnet_domains:")
        sb.appendLine("    - \".ts.net\"")
        sb.appendLine("  bypass_domains:")
        sb.appendLine("    - \".local\"")
        sb.appendLine("    - \".internal\"")
        sb.appendLine()
        sb.appendLine("identity:")
        sb.appendLine("  admin_bearer_token: $adminTokenRef")
        sb.appendLine()
        sb.appendLine("vault:")
        sb.appendLine("  enforce_mode_0600: true")
        sb.appendLine()
        sb.appendLine("mesh:")
        sb.appendLine("  node_id: \"android-local\"")
        sb.appendLine("  tailscale_enabled: false")
        sb.appendLine()
        sb.appendLine("portal:")
        sb.appendLine("  title: \"Cardo Hub\"")
        sb.appendLine("  groups:")
        sb.appendLine("    - id: \"local\"")
        sb.appendLine("      title: \"Local Loopback\"")
        sb.appendLine("      services:")
        sb.appendLine("        - id: \"cardo-hub\"")
        sb.appendLine("          name: \"Cardo Local Hub\"")
        sb.appendLine("          local_url: \"http://127.0.0.1:$port\"")
        sb.appendLine("          health_url: \"http://127.0.0.1:$port/healthz\"")
        sb.appendLine()
        sb.appendLine("control_mcp:")
        sb.appendLine("  enabled: true")
        sb.appendLine("  path: \"/cardo/mcp\"")
        sb.appendLine("  auth_scheme: \"admin_bearer\"")
        sb.appendLine("  allow_apply: true")
        sb.appendLine()
        sb.appendLine("update:")
        sb.appendLine("  enabled: true")
        sb.appendLine("  repo: \"veritaswiki/cardo\"")
        if (pubkey.isNotEmpty()) {
            sb.appendLine("  publisher_pubkey_hex: ${yamlQuote(pubkey)}")
        }
        if (prefs.explicitProxyMode && prefs.externalProxyUrl.isNotEmpty()) {
            sb.appendLine("  proxy_url: ${yamlQuote(prefs.externalProxyUrl)}")
        }

        val cfg = configFile(context)
        cfg.writeText(sb.toString(), Charsets.UTF_8)
        chmodQuiet(cfg, MODE_FILE_0600)
    }

    private fun ensurePrivateDir(dir: File) {
        if (!dir.exists()) {
            dir.mkdirs()
        }
        chmodQuiet(dir, MODE_DIR_0700)
    }

    private fun ensureTokenFile(file: File) {
        if (!file.exists() || file.length() < 32L) {
            val bytes = ByteArray(32)
            SecureRandom().nextBytes(bytes)
            val hex = bytes.joinToString("") { "%02x".format(it) }
            file.writeText("$hex\n", Charsets.UTF_8)
        }
        chmodQuiet(file, MODE_FILE_0600)
    }

    private fun chmodQuiet(file: File, mode: Int) {
        try {
            Os.chmod(file.absolutePath, mode)
        } catch (_: Throwable) {
            // Best-effort on filesystems without POSIX mode support
        }
    }

    private fun yamlQuote(value: String): String {
        val cleaned = value.replace("\r", "").replace("\n", "")
        val escaped = cleaned.replace("\\", "\\\\").replace("\"", "\\\"")
        return "\"$escaped\""
    }
}
