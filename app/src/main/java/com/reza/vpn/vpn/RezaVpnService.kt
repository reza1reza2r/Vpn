package com.reza.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.reza.vpn.MainActivity
import com.reza.vpn.R
import com.reza.vpn.data.ConfigBuilder
import com.reza.vpn.data.Repo
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray

/**
 * Android VpnService that hands the TUN interface directly to Xray-core's `tun` inbound
 * (`CoreController.startLoop(config, tunFd)`), then polls the core's outbound traffic counters.
 */
class RezaVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.reza.vpn.action.START"
        const val ACTION_STOP = "com.reza.vpn.action.STOP"
        private const val CHANNEL_ID = "reza_vpn_status"
        private const val NOTIF_ID = 1001
        private const val VPN_MTU = 1500
        private const val VPN_ADDRESS_V4 = "10.10.14.1"
        private const val VPN_ADDRESS_V6 = "fc00::10:10:14:1"

        @Volatile
        var activeController: CoreController? = null
            private set
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var controller: CoreController? = null
    private var statsJob: Job? = null
    @Volatile
    private var running = false

    private val callback = object : CoreCallbackHandler {
        override fun onEmitStatus(p0: Long, p1: String?): Long {
            VpnController.log(p1 ?: "")
            return 0L
        }

        override fun shutdown(): Long = 0L

        override fun startup(): Long = 0L
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> {
                if (!ensureForeground()) {
                    VpnController.onError("Failed to start foreground service")
                    stopSelf()
                    return START_NOT_STICKY
                }
                if (!startVpn()) {
                    stopVpn()
                    return START_NOT_STICKY
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        running = false
        statsJob?.cancel()
        try {
            controller?.stopLoop()
        } catch (_: Exception) {
        }
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        if (VpnController.state.value.phase != VpnController.Phase.DISCONNECTING) {
            VpnController.onDisconnected()
        }
        super.onDestroy()
    }

    // ───────────────────────── notification ─────────────────────────

    private fun ensureForeground(): Boolean {
        return try {
            createChannel()
            val notification = buildNotification()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, notification)
            }
            true
        } catch (e: Exception) {
            VpnController.log("foreground error: ${e.message}")
            false
        }
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.vpn_channel_name),
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = getString(R.string.vpn_channel_desc)
                    setShowBadge(false)
                }
                nm.createNotificationChannel(channel)
            }
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val openPending = PendingIntent.getActivity(
            this, 0, openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = Intent(this, RezaVpnService::class.java).setAction(ACTION_STOP)
        val stopPending = PendingIntent.getService(
            this, 1, stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val title = Repo.selectedProfile()?.name.orEmpty().ifBlank { "Reza VPN" }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_reza)
            .setContentTitle("Reza · Connected")
            .setContentText(title)
            .setContentIntent(openPending)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(0, getString(R.string.vpn_notification_stop), stopPending)
            .build()
    }

    // ───────────────────────── VPN + Xray core ─────────────────────────

    private fun startVpn(): Boolean {
        val profile = Repo.selectedProfile()
        if (profile == null) {
            VpnController.onError("No config selected")
            return false
        }
        // v1.0.5: extract geoip.dat / geosite.dat from APK assets into app_assets BEFORE building
        // the config, so geoip:ir & friends are only emitted when the files are really on disk.
        try {
            CoreEnv.ensureInitialized(applicationContext)
        } catch (e: Throwable) {
            VpnController.log("Core env init warning: ${e.message ?: e.javaClass.simpleName}")
        }
        val hasGeoip = CoreEnv.hasGeoip(this)
        val hasGeosite = CoreEnv.hasGeosite(this)
        if (!hasGeoip || !hasGeosite) {
            VpnController.log(
                "Geodata missing (geoip=${hasGeoip}, geosite=${hasGeosite}) — geo rules stripped from routing"
            )
        } else {
            VpnController.log("Geodata ready in ${CoreEnv.dir(this).absolutePath}")
        }
        val settings = Repo.settings.value
        val options = ConfigBuilder.Options.from(
            settings,
            includeTun = true,
            mtu = VPN_MTU,
            hasGeoip = hasGeoip,
            hasGeosite = hasGeosite
        )
        val configJson = try {
            ConfigBuilder.build(profile, options)
        } catch (e: Exception) {
            VpnController.onError("Config error: ${e.message}")
            return false
        }
        VpnController.log("Starting Xray-core for ${profile.name} (${profile.protocol.label})")

        val builder = Builder()
            .setSession("Reza")
            .setMtu(VPN_MTU)
            .addAddress(VPN_ADDRESS_V4, 30)
            .addRoute("0.0.0.0", 0)

        if (settings.enableIpv6) {
            builder.addAddress(VPN_ADDRESS_V6, 126)
            builder.addRoute("::", 0)
        }

        // DNS servers for the VPN interface
        settings.vpnDns.split(",").map { it.trim() }.filter { isIpLiteral(it) }.forEach {
            try {
                builder.addDnsServer(it)
            } catch (_: Exception) {
            }
        }

        // Per-app proxy
        configurePerApp(builder, settings)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                builder.setMetered(false)
            } catch (_: Exception) {
            }
        }

        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }

        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            VpnController.onError("VPN establish failed: ${e.message}")
            return false
        }
        if (pfd == null) {
            VpnController.onError("VPN permission denied")
            return false
        }
        vpnInterface = pfd

        try {
            // CoreEnv.ensureInitialized was already run above (idempotent); re-assert it is ready.
            CoreEnv.ensureInitialized(applicationContext)
            val ctrl = controller ?: Libv2ray.newCoreController(callback).also { controller = it }
            ctrl.startLoop(configJson, pfd.fd)
            activeController = ctrl
        } catch (e: Throwable) {
            VpnController.onError("Core start failed: ${e.message ?: e.javaClass.simpleName}")
            VpnController.log("Core start failed: ${e.message}")
            return false
        }

        running = true
        VpnController.onConnected(profile.name, System.currentTimeMillis())
        startStatsPolling()
        return true
    }

    private fun configurePerApp(builder: Builder, settings: com.reza.vpn.data.AppSettings) {
        val self = packageName
        val apps = settings.perAppSet
        if (!settings.perAppProxy || apps.isEmpty()) {
            try {
                builder.addDisallowedApplication(self)
            } catch (_: PackageManager.NameNotFoundException) {
            }
            return
        }
        if (settings.bypassApps) {
            try {
                builder.addDisallowedApplication(self)
            } catch (_: PackageManager.NameNotFoundException) {
            }
            apps.forEach { pkg ->
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
        } else {
            apps.filter { it != self }.forEach { pkg ->
                try {
                    builder.addAllowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
        }
    }

    private fun startStatsPolling() {
        statsJob?.cancel()
        statsJob = scope.launch {
            while (isActive && running) {
                try {
                    val ctrl = controller
                    if (ctrl != null && ctrl.isRunning) {
                        val raw = ctrl.queryAllOutboundTrafficStats()
                        val (up, down) = parseTraffic(raw)
                        VpnController.addTraffic(up, down)
                    }
                } catch (_: Throwable) {
                }
                delay(1000)
            }
        }
    }

    private fun stopVpn() {
        running = false
        activeController = null
        statsJob?.cancel()
        statsJob = null
        try {
            controller?.stopLoop()
        } catch (e: Throwable) {
            VpnController.log("stopLoop: ${e.message}")
        }
        VpnController.onDisconnected()
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        stopSelf()
    }

    private fun isIpLiteral(value: String): Boolean {
        if (value.isBlank()) return false
        if (value.contains(':')) return value.all { it.isLetterOrDigit() || it == ':' || it == '.' }
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && (p.toIntOrNull() ?: 256) <= 255 }
    }

    /** Parses `tag,direction,value;...` from `queryAllOutboundTrafficStats` and sums proxy traffic. */
    private fun parseTraffic(payload: String): Pair<Long, Long> {
        var up = 0L
        var down = 0L
        payload.split(';').forEach { entry ->
            if (entry.isBlank()) return@forEach
            val parts = entry.split(',', limit = 3)
            if (parts.size != 3) return@forEach
            val tag = parts[0]
            val dir = parts[1]
            val value = parts[2].toLongOrNull() ?: return@forEach
            if (tag == ConfigBuilder.TAG_DIRECT || tag == ConfigBuilder.TAG_BLOCK) return@forEach
            when (dir) {
                "uplink" -> up += value
                "downlink" -> down += value
            }
        }
        return up to down
    }
}
