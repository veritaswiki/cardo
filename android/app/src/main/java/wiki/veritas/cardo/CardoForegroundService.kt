package wiki.veritas.cardo

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicBoolean

class CardoForegroundService : Service() {

    enum class EngineState {
        STOPPED,
        STARTING,
        RUNNING,
        ERROR
    }

    companion object {
        const val ACTION_START = "wiki.veritas.cardo.ACTION_START"
        const val ACTION_RESTART = "wiki.veritas.cardo.ACTION_RESTART"
        const val ACTION_STOP = "wiki.veritas.cardo.ACTION_STOP"

        private const val CHANNEL_ID = "cardo_engine_channel"
        private const val NOTIFICATION_ID = 1088
        private const val MAX_LOG_LINES = 60

        @Volatile
        var engineState: EngineState = EngineState.STOPPED
            private set

        @Volatile
        var lastError: String? = null
            private set

        @Volatile
        var activePort: Int = AndroidCardoPrefs.DEFAULT_PORT
            private set

        private val logRing = ArrayDeque<String>(MAX_LOG_LINES)

        fun recentLogs(): String = synchronized(logRing) {
            logRing.joinToString("\n")
        }

        private fun appendLog(line: String) {
            synchronized(logRing) {
                while (logRing.size >= MAX_LOG_LINES) {
                    logRing.removeFirst()
                }
                logRing.addLast(line)
            }
        }
    }

    private val running = AtomicBoolean(false)
    private var supervisorThread: Thread? = null

    @Volatile
    private var childProcess: Process? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        when (action) {
            ACTION_STOP -> {
                stopEngine()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RESTART -> {
                stopEngine()
                startForegroundWithNotice("Restarting Cardo engine...")
                startEngine()
                return START_STICKY
            }
            else -> {
                val prefs = CardoConfigManager.ensureInitialized(this)
                activePort = prefs.port
                startForegroundWithNotice("Loopback 127.0.0.1:${prefs.port} (zero-VPN)")
                if (!running.get()) {
                    startEngine()
                }
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopEngine()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startEngine() {
        val prefs = CardoConfigManager.ensureInitialized(this)
        activePort = prefs.port
        val binFile = File(applicationInfo.nativeLibraryDir, "libcardo_bin.so")
        val cfgFile = CardoConfigManager.configFile(this)

        if (!binFile.exists() || !binFile.canExecute()) {
            engineState = EngineState.ERROR
            lastError = "Native engine binary missing or not executable: ${binFile.absolutePath}"
            appendLog(lastError!!)
            updateNotification("Engine binary unavailable")
            return
        }

        running.set(true)
        engineState = EngineState.STARTING
        lastError = null

        val thread = Thread({
            var consecutiveFastCrashes = 0
            while (running.get()) {
                val startedAt = System.currentTimeMillis()
                try {
                    val pb = ProcessBuilder(binFile.absolutePath, "--config", cfgFile.absolutePath)
                        .directory(filesDir)
                        .redirectErrorStream(true)
                    pb.environment()["CARDO_WORKER_THREADS"] = "2"
                    pb.environment()["RUST_LOG"] = "cardo=info,cardo_kernel=info"

                    val proc = pb.start()
                    childProcess = proc
                    engineState = EngineState.RUNNING
                    updateNotification("Running on 127.0.0.1:${prefs.port}")

                    BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            appendLog(line!!)
                        }
                    }

                    val code = proc.waitFor()
                    childProcess = null
                    if (!running.get()) {
                        break
                    }

                    val uptimeMs = System.currentTimeMillis() - startedAt
                    if (uptimeMs < 4000L) {
                        consecutiveFastCrashes += 1
                    } else {
                        consecutiveFastCrashes = 0
                    }

                    appendLog("[supervisor] cardo exited with code=$code (uptime=${uptimeMs}ms)")
                    if (consecutiveFastCrashes >= 5) {
                        engineState = EngineState.ERROR
                        lastError = "Engine exited repeatedly (code=$code). Check outbound proxy URL or logs."
                        updateNotification("Engine paused after repeated exits")
                        running.set(false)
                        break
                    }

                    engineState = EngineState.STARTING
                    val backoffMs = (1000L * (1 shl consecutiveFastCrashes.coerceAtMost(3))).coerceAtMost(8000L)
                    Thread.sleep(backoffMs)
                } catch (e: InterruptedException) {
                    break
                } catch (e: Throwable) {
                    if (!running.get()) break
                    engineState = EngineState.ERROR
                    lastError = e.message ?: e.javaClass.simpleName
                    appendLog("[supervisor] spawn failure: $lastError")
                    updateNotification("Engine error")
                    running.set(false)
                    break
                }
            }
            if (!running.get() && engineState != EngineState.ERROR) {
                engineState = EngineState.STOPPED
            }
        }, "cardo-supervisor")
        supervisorThread = thread
        thread.start()
    }

    private fun stopEngine() {
        running.set(false)
        val proc = childProcess
        childProcess = null
        if (proc != null) {
            try {
                proc.destroy()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    if (!proc.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) {
                        proc.destroyForcibly()
                    }
                }
            } catch (_: Throwable) {
                try {
                    proc.destroyForcibly()
                } catch (_: Throwable) {
                }
            }
        }
        supervisorThread?.interrupt()
        supervisorThread = null
        if (engineState != EngineState.ERROR) {
            engineState = EngineState.STOPPED
        }
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notif_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.notif_channel_desc)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, CardoForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Cardo Hub v${BuildConfig.CARDO_VERSION_NAME}")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
            .setOngoing(true)
            .setContentIntent(openPending)
            .addAction(
                Notification.Action.Builder(
                    null as android.graphics.drawable.Icon?,
                    "Stop",
                    stopPending
                ).build()
            )
            .build()
    }

    private fun startForegroundWithNotice(text: String) {
        val notification = buildNotification(text)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(text: String) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, buildNotification(text))
    }
}
