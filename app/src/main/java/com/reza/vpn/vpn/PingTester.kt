package com.reza.vpn.vpn

import android.content.Context
import com.reza.vpn.data.ConfigBuilder
import com.reza.vpn.data.Profile
import com.reza.vpn.data.ProtocolType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import libv2ray.Libv2ray

object PingTester {
    /** Measures real latency through Xray-core (`measureOutboundDelay`). Returns ms or -1 on failure. */
    suspend fun ping(context: Context, profile: Profile, allowInsecure: Boolean): Long = withContext(Dispatchers.IO) {
        try {
            // v1.0.5: make sure Xray's env (and geoip/geosite files) are ready before measuring.
            try {
                CoreEnv.ensureInitialized(context.applicationContext)
            } catch (_: Throwable) {
            }
            val config = if (profile.protocol == ProtocolType.JSON) {
                ConfigBuilder.buildForMeasure(profile, allowInsecure)
            } else {
                ConfigBuilder.buildForMeasure(profile, allowInsecure)
            }
            var best = -1L
            for (url in ConfigBuilder.DELAY_TEST_URLS) {
                val r = try {
                    Libv2ray.measureOutboundDelay(config, url)
                } catch (_: Throwable) {
                    -1L
                }
                if (r > 0) {
                    best = r
                    break
                }
            }
            best
        } catch (_: Throwable) {
            -1L
        }
    }

    /** Pings many profiles concurrently (max 6 at a time) and reports each result. */
    suspend fun pingAll(
        context: Context,
        profiles: List<Profile>,
        allowInsecure: Boolean,
        onStart: (Profile) -> Unit = {},
        onResult: (Profile, Long) -> Unit
    ) = coroutineScope {
        val semaphore = Semaphore(6)
        profiles.map { profile ->
            async(Dispatchers.IO) {
                semaphore.withPermit {
                    withContext(Dispatchers.Main) { onStart(profile) }
                    val result = ping(context, profile, allowInsecure)
                    withContext(Dispatchers.Main) { onResult(profile, result) }
                }
            }
        }.awaitAll()
    }
}
