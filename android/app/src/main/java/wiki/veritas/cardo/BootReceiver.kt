package wiki.veritas.cardo

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val prefs = CardoConfigManager.loadPrefs(context)
        if (!prefs.autoStartOnBoot) return

        val svc = Intent(context, CardoForegroundService::class.java).apply {
            action = CardoForegroundService.ACTION_START
        }
        try {
            context.startForegroundService(svc)
        } catch (_: Throwable) {
            // Android 12+ background start restrictions may defer until app open
        }
    }
}
