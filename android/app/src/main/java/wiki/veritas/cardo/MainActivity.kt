package wiki.veritas.cardo

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.net.HttpURLConnection
import java.net.URL

class MainActivity : Activity() {

    private lateinit var rootLayout: FrameLayout
    private lateinit var webView: WebView
    private lateinit var statusOverlay: LinearLayout
    private lateinit var statusTitle: TextView
    private lateinit var statusSubtitle: TextView
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var destroyed = false
    private var loadedUrl: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 101)
        }

        val prefs = CardoConfigManager.ensureInitialized(this)
        buildUi()
        startEngineService(CardoForegroundService.ACTION_START)
        waitForHealthAndLoad(prefs.port, forceReload = false)
    }

    override fun onDestroy() {
        destroyed = true
        mainHandler.removeCallbacksAndMessages(null)
        webView.destroy()
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (this::webView.isInitialized && webView.canGoBack()) {
            webView.goBack()
        } else {
            @Suppress("DEPRECATION")
            super.onBackPressed()
        }
    }

    private fun isDarkMode(): Boolean {
        val uiMode = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        return uiMode == Configuration.UI_MODE_NIGHT_YES
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun buildUi() {
        val dark = isDarkMode()
        val bgColor = if (dark) Color.parseColor("#0B0D12") else Color.parseColor("#F9F8F5")
        val surfaceColor = if (dark) Color.parseColor("#181C26") else Color.parseColor("#FFFFFF")
        val borderColor = if (dark) Color.parseColor("#2A3040") else Color.parseColor("#DCD8CE")
        val inkPrimary = if (dark) Color.parseColor("#F4F6FA") else Color.parseColor("#16191F")
        val inkMuted = if (dark) Color.parseColor("#8892A4") else Color.parseColor("#576071")

        rootLayout = FrameLayout(this).apply {
            setBackgroundColor(bgColor)
            setOnApplyWindowInsetsListener { view, insets ->
                if (Build.VERSION.SDK_INT >= 30) {
                    val bars = insets.getInsets(WindowInsets.Type.systemBars())
                    view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                } else {
                    @Suppress("DEPRECATION")
                    view.setPadding(
                        insets.systemWindowInsetLeft,
                        insets.systemWindowInsetTop,
                        insets.systemWindowInsetRight,
                        insets.systemWindowInsetBottom
                    )
                }
                insets
            }
        }

        webView = WebView(this).apply {
            setBackgroundColor(bgColor)
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.javaScriptCanOpenWindowsAutomatically = false
            settings.cacheMode = WebSettings.LOAD_DEFAULT
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val uri = request?.url ?: return false
                    val host = uri.host?.lowercase().orEmpty()
                    if (host == "127.0.0.1" || host == "localhost") {
                        return false
                    }
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, uri))
                    } catch (_: Throwable) {
                    }
                    return true
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    statusOverlay.visibility = View.GONE
                }
            }
        }
        rootLayout.addView(
            webView,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        )

        statusOverlay = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(bgColor)
            setPadding(dp(28), dp(28), dp(28), dp(28))
        }
        statusTitle = TextView(this).apply {
            text = "Starting Cardo Hub"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
            setTextColor(inkPrimary)
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
            gravity = Gravity.CENTER
        }
        statusSubtitle = TextView(this).apply {
            text = "Binding 127.0.0.1 loopback engine (zero VPN takeover)..."
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(inkMuted)
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, 0)
        }
        statusOverlay.addView(statusTitle)
        statusOverlay.addView(statusSubtitle)
        rootLayout.addView(
            statusOverlay,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        )

        val settingsButton = TextView(this).apply {
            text = "3-Lane"
            contentDescription = "Android 3-Lane and proxy coexistence settings"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(inkPrimary)
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            gravity = Gravity.CENTER
            minWidth = dp(64)
            minHeight = dp(44)
            setPadding(dp(12), 0, dp(12), 0)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(10).toFloat()
                setColor(surfaceColor)
                setStroke(dp(1), borderColor)
            }
            elevation = dp(4).toFloat()
            setOnClickListener { openCoexistenceDialog() }
        }
        val fabParams = FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.WRAP_CONTENT,
            dp(44),
            Gravity.BOTTOM or Gravity.END
        ).apply {
            marginEnd = dp(14)
            bottomMargin = dp(68)
        }
        rootLayout.addView(settingsButton, fabParams)

        setContentView(rootLayout)
    }

    private fun startEngineService(action: String) {
        val intent = Intent(this, CardoForegroundService::class.java).apply {
            this.action = action
        }
        startForegroundService(intent)
    }

    private fun waitForHealthAndLoad(port: Int, forceReload: Boolean) {
        statusOverlay.visibility = View.VISIBLE
        statusTitle.text = "Starting Cardo Hub"
        statusSubtitle.text = "Waiting for http://127.0.0.1:$port/healthz..."

        Thread({
            val deadline = System.currentTimeMillis() + 15_000L
            var ready = false
            while (!destroyed && System.currentTimeMillis() < deadline) {
                if (CardoForegroundService.engineState == CardoForegroundService.EngineState.ERROR) {
                    break
                }
                if (probeHealth(port)) {
                    ready = true
                    break
                }
                try {
                    Thread.sleep(180L)
                } catch (_: InterruptedException) {
                    return@Thread
                }
            }

            if (destroyed) return@Thread
            mainHandler.post {
                if (destroyed) return@post
                if (ready) {
                    injectSessionCookieAndLoad(port, forceReload)
                } else {
                    statusTitle.text = "Engine startup interrupted"
                    statusSubtitle.text = CardoForegroundService.lastError
                        ?: "Could not reach 127.0.0.1:$port/healthz. Tap 3-Lane to inspect settings."
                }
            }
        }, "cardo-health-wait").start()
    }

    private fun probeHealth(port: Int): Boolean {
        return try {
            val conn = (URL("http://127.0.0.1:$port/healthz").openConnection() as HttpURLConnection).apply {
                connectTimeout = 500
                readTimeout = 500
                requestMethod = "GET"
            }
            val code = conn.responseCode
            conn.disconnect()
            code == 200
        } catch (_: Throwable) {
            false
        }
    }

    private fun injectSessionCookieAndLoad(port: Int, forceReload: Boolean) {
        val baseUrl = "http://127.0.0.1:$port"
        val adminToken = CardoConfigManager.readAdminToken(this)
        val cm = CookieManager.getInstance()
        cm.setAcceptCookie(true)
        cm.setCookie(baseUrl, "cardo_session=$adminToken; Path=/; HttpOnly; SameSite=Strict")
        cm.flush()

        val target = "$baseUrl/"
        if (forceReload || loadedUrl != target) {
            loadedUrl = target
            webView.loadUrl(target)
        } else {
            webView.reload()
        }
    }

    private fun openCoexistenceDialog() {
        val prefs = CardoConfigManager.loadPrefs(this)
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(8))
        }

        val statusLine = TextView(this).apply {
            text = "Engine: ${CardoForegroundService.engineState.name} · 127.0.0.1:${prefs.port}"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            typeface = Typeface.MONOSPACE
            setPadding(0, 0, 0, dp(10))
        }
        container.addView(statusLine)

        val detectedPortsView = TextView(this).apply {
            text = "Scanning local proxy ports..."
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, 0, 0, dp(10))
        }
        container.addView(detectedPortsView)

        val modeGroup = RadioGroup(this)
        val modeTun = RadioButton(this).apply {
            id = View.generateViewId()
            text = "Mode 2A — Transparent TUN (default with Bettbox/Mihomo)"
        }
        val modeProxy = RadioButton(this).apply {
            id = View.generateViewId()
            text = "Mode 2B — Explicit local proxy (for per-app bypass)"
        }
        modeGroup.addView(modeTun)
        modeGroup.addView(modeProxy)
        modeGroup.check(if (prefs.explicitProxyMode) modeProxy.id else modeTun.id)
        container.addView(modeGroup)

        val proxyLabel = TextView(this).apply {
            text = "Lane 3 External Proxy URL (loopback only)"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, dp(10), 0, dp(4))
        }
        val proxyInput = EditText(this).apply {
            hint = "socks5h://127.0.0.1:7890"
            setText(prefs.externalProxyUrl)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        }
        container.addView(proxyLabel)
        container.addView(proxyInput)

        val tailnetLabel = TextView(this).apply {
            text = "Lane 2 Tailnet SOCKS5 URL (optional)"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, dp(8), 0, dp(4))
        }
        val tailnetInput = EditText(this).apply {
            hint = "socks5h://127.0.0.1:1055"
            setText(prefs.tailnetSocksUrl)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        }
        container.addView(tailnetLabel)
        container.addView(tailnetInput)

        val autoStartCheck = CheckBox(this).apply {
            text = "Auto-start loopback engine on boot"
            isChecked = prefs.autoStartOnBoot
            setPadding(0, dp(8), 0, dp(8))
        }
        container.addView(autoStartCheck)

        val quickActions = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(6), 0, 0)
        }
        quickActions.addView(Button(this).apply {
            text = "Copy Package ID (wiki.veritas.cardo) for Bypass"
            isAllCaps = false
            setOnClickListener { copyText("Cardo package", "wiki.veritas.cardo") }
        })
        quickActions.addView(Button(this).apply {
            text = "Copy Local Endpoint (http://127.0.0.1:${prefs.port})"
            isAllCaps = false
            setOnClickListener { copyText("Cardo endpoint", "http://127.0.0.1:${prefs.port}") }
        })
        quickActions.addView(Button(this).apply {
            text = "Copy Local AI Token"
            isAllCaps = false
            setOnClickListener { copyText("Cardo AI token", CardoConfigManager.readAiToken(this@MainActivity)) }
        })
        container.addView(quickActions)

        val scroll = ScrollView(this).apply { addView(container) }

        Thread({
            val ports = CardoConfigManager.probeLocalProxyPorts()
            mainHandler.post {
                if (ports.isEmpty()) {
                    detectedPortsView.text = "Detected local proxy ports: none (Mode 2A Transparent TUN ready)"
                } else {
                    detectedPortsView.text = "Detected local proxy ports: ${ports.joinToString(", ") { "127.0.0.1:$it" }}"
                    if (proxyInput.text.isNullOrBlank()) {
                        proxyInput.hint = "socks5h://127.0.0.1:${ports.first()}"
                    }
                }
            }
        }, "cardo-proxy-probe").start()

        AlertDialog.Builder(this)
            .setTitle("Cardo Android · 3-Lane Coexistence")
            .setView(scroll)
            .setPositiveButton("Save & Reload") { _, _ ->
                val updated = prefs.copy(
                    explicitProxyMode = modeGroup.checkedRadioButtonId == modeProxy.id,
                    externalProxyUrl = proxyInput.text.toString().trim(),
                    tailnetSocksUrl = tailnetInput.text.toString().trim(),
                    autoStartOnBoot = autoStartCheck.isChecked
                )
                val res = CardoConfigManager.savePrefsAndRegenerateConfig(this, updated)
                if (res.isFailure) {
                    Toast.makeText(this, res.exceptionOrNull()?.message ?: "Invalid proxy URL", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }
                startEngineService(CardoForegroundService.ACTION_RESTART)
                waitForHealthAndLoad(updated.port, forceReload = true)
            }
            .setNeutralButton("Stop Engine") { _, _ ->
                startEngineService(CardoForegroundService.ACTION_STOP)
                Toast.makeText(this, "Cardo local engine stopped", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun copyText(label: String, text: String) {
        val cm = getSystemService(ClipboardManager::class.java) ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "Copied $label", Toast.LENGTH_SHORT).show()
    }

    private fun dp(value: Int): Int {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics
        ).toInt()
    }
}
