package com.callsniffer

import android.app.*
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.*
import java.io.FileInputStream
import java.io.FileOutputStream

class SnifferService : VpnService() {
    private var vpn: ParcelFileDescriptor? = null
    private var job: Job? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    companion object {
        const val CH = "sniffer"
        const val NID = 1001
        var isRunning = false
    }

    override fun onCreate() { super.onCreate(); createChannel() }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "STOP") { stop(); return START_NOT_STICKY }
        if (vpn == null) start()
        return START_STICKY
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            val ch = NotificationChannel(CH, "Call Sniffer", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }

    private fun buildNotif(): Notification {
        val stop = PendingIntent.getService(this, 0,
            Intent(this, SnifferService::class.java).setAction("STOP"),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, CH)
            .setContentTitle("Call Sniffer")
            .setContentText("يستخرج IPs المكالمات...")
            .setSmallIcon(android.R.drawable.ic_menu_view)
            .setOngoing(true)
            .addAction(0, "إيقاف", stop)
            .build()
    }

    private fun start() {
        val b = Builder()
        b.setSession("CallSniffer")
        b.addAddress("10.0.0.2", 32)
        b.addRoute("0.0.0.0", 0)
        b.addDnsServer("1.1.1.1")
        b.setMtu(1500)
        try { b.addDisallowedApplication(packageName) } catch (_: Exception) {}
        vpn = b.establish()
        val fd = vpn?.fileDescriptor ?: return
        isRunning = true
        startForeground(NID, buildNotif())

        job = scope.launch {
            val input = FileInputStream(fd)
            val output = FileOutputStream(fd)
            val buf = ByteArray(32767)
            while (isActive) {
                val n = try { input.read(buf) } catch (_: Exception) { break }
                if (n <= 0) continue
                try { PacketAnalyzer.analyze(buf, n) } catch (_: Exception) {}
            }
            input.close(); output.close()
        }
    }

    private fun stop() {
        isRunning = false
        job?.cancel()
        scope.cancel()
        try { vpn?.close() } catch (_: Exception) {}
        vpn = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() { stop(); super.onDestroy() }
}
