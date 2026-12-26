package com.reza.vpn

import android.app.Application
import com.reza.vpn.data.Repo
import com.reza.vpn.vpn.CoreEnv

class RezaApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Repo.init(this)
        // v1.0.5: extract geoip.dat / geosite.dat into app_assets early (off the main thread) so
        // the first VPN connect and latency tests already have Xray's asset directory ready.
        Thread({
            try {
                CoreEnv.ensureInitialized(this)
            } catch (_: Throwable) {
            }
        }, "reza-core-env").start()
    }
}
