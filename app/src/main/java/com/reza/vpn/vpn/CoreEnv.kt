package com.reza.vpn.vpn

import android.content.Context
import com.reza.vpn.BuildConfig
import go.Seq
import libv2ray.Libv2ray
import java.io.File
import java.io.FileOutputStream

/**
 * Single entry point for initializing Xray-core's environment.
 *
 * libv2ray resolves `geoip:ir` / `geosite:…` rules from the directory passed to
 * `Libv2ray.initCoreEnv` (it sets `xray.location.asset` to that path). The .dat files are bundled
 * in the APK's `assets/` (merged from libv2ray.aar) but Android does not put them on the
 * filesystem, so before the core starts they must be extracted into that directory — otherwise
 * Xray fails with `failed to open geoip.dat > stat …/app_assets/geoip.dat: no such file or directory`.
 */
object CoreEnv {
    private val lock = Any()
    @Volatile
    private var initialized = false

    val GEOIP = "geoip.dat"
    val GEOSITE = "geosite.dat"
    val ASSET_FILES = listOf(GEOIP, GEOSITE)

    private const val PREFS = "reza_core_assets"
    private const val KEY_VERSION = "version"
    private const val KEY_SIZE_PREFIX = "size_"

    /** Same directory `getDir("assets", MODE_PRIVATE)` creates: `/data/user/0/com.reza.vpn/app_assets`. */
    fun dir(context: Context): File = context.getDir("assets", Context.MODE_PRIVATE)

    fun hasGeoip(context: Context): Boolean = File(dir(context), GEOIP).let { it.isFile && it.length() > 0L }

    fun hasGeosite(context: Context): Boolean = File(dir(context), GEOSITE).let { it.isFile && it.length() > 0L }

    /**
     * Copies geoip.dat / geosite.dat from the APK assets into [dir] whenever they are missing,
     * a previous copy was incomplete, or the app was updated (versionCode changed).
     * Returns true when both files are present afterwards.
     */
    fun ensureGeodata(context: Context, targetDir: File): Boolean {
        if (!targetDir.exists()) targetDir.mkdirs()
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val version = BuildConfig.VERSION_CODE.toLong()
        val upToDate = prefs.getLong(KEY_VERSION, -1L) == version && ASSET_FILES.all { name ->
            val f = File(targetDir, name)
            f.isFile && f.length() > 0L && f.length() == prefs.getLong(KEY_SIZE_PREFIX + name, -1L)
        }
        if (!upToDate) {
            ASSET_FILES.forEach { name ->
                val target = File(targetDir, name)
                val tmp = File(targetDir, "$name.tmp")
                var copied = false
                try {
                    context.assets.open(name).use { input ->
                        FileOutputStream(tmp).use { out -> input.copyTo(out, 256 * 1024) }
                    }
                    copied = tmp.length() > 0L
                } catch (_: Throwable) {
                    copied = false
                }
                if (copied) {
                    if (target.exists()) target.delete()
                    if (!tmp.renameTo(target)) {
                        tmp.copyTo(target, overwrite = true)
                        tmp.delete()
                    }
                    prefs.edit().putLong(KEY_SIZE_PREFIX + name, target.length()).apply()
                } else {
                    try {
                        tmp.delete()
                    } catch (_: Throwable) {
                    }
                }
            }
            if (ASSET_FILES.all { File(targetDir, it).let { f -> f.isFile && f.length() > 0L } }) {
                prefs.edit().putLong(KEY_VERSION, version).apply()
            }
        }
        return ASSET_FILES.all { File(targetDir, it).let { f -> f.isFile && f.length() > 0L } }
    }

    /** Idempotent, thread-safe. Blocks while the (first) geodata extraction runs. */
    fun ensureInitialized(context: Context) {
        if (initialized) return
        val app = context.applicationContext
        synchronized(lock) {
            if (initialized) return
            Seq.setContext(app)
            val targetDir = dir(app)
            try {
                ensureGeodata(app, targetDir)
            } catch (_: Throwable) {
                // ConfigBuilder is defensive: geo rules get stripped if the files are missing.
            }
            // v1.0.7 fix: libv2ray v26.12.22 InitCoreEnv(envPath, key) only sets the
            // `xray.xudp.basekey` env var when key is non-empty; Xray-core's
            // common/xudp.reloadEnvSettings() treats an empty var as "generate a random
            // 32-byte key" (ensureBaseKey). Xray-core requires the var — when set — to be
            // base64.RawURLEncoding of exactly 32 bytes; passing the UUID deviceId (which is
            // needed only for X-HWID subscription headers) crashed core start with
            // `xray.xudp.basekey: invalid value (BaseKey must be 32 bytes)`.
            Libv2ray.initCoreEnv(targetDir.absolutePath, "")
            initialized = true
        }
    }
}
