package com.reza.vpn.data

import android.content.Context
import android.content.SharedPreferences
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.util.UUID

/**
 * SharedPreferences-backed store for profiles, subscriptions, settings and the persistent device ID.
 */
object Repo {
    private const val PREFS = "reza_vpn_prefs"
    private const val KEY_PROFILES = "profiles"
    private const val KEY_SUBS = "subscriptions"
    private const val KEY_SETTINGS = "settings"
    private const val KEY_SELECTED = "selected_profile"
    private const val KEY_DEVICE_ID = "device_id"

    private val gson = Gson()
    private lateinit var prefs: SharedPreferences
    private val lock = Any()

    private val _profiles = MutableStateFlow<List<Profile>>(emptyList())
    val profiles: StateFlow<List<Profile>> = _profiles

    private val _subscriptions = MutableStateFlow<List<Subscription>>(emptyList())
    val subscriptions: StateFlow<List<Subscription>> = _subscriptions

    private val _settings = MutableStateFlow(AppSettings())
    val settings: StateFlow<AppSettings> = _settings

    private val _selectedId = MutableStateFlow<String?>(null)
    val selectedId: StateFlow<String?> = _selectedId

    private val _pinging = MutableStateFlow<Set<String>>(emptySet())
    val pinging: StateFlow<Set<String>> = _pinging

    var deviceId: String = ""
        private set

    fun init(context: Context) {
        if (::prefs.isInitialized) return
        synchronized(lock) {
            if (::prefs.isInitialized) return
            prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            deviceId = prefs.getString(KEY_DEVICE_ID, null)
                ?: UUID.randomUUID().toString().also { prefs.edit().putString(KEY_DEVICE_ID, it).apply() }
            _profiles.value = gson.fromJson<List<Profile>>(
                prefs.getString(KEY_PROFILES, null),
                object : TypeToken<List<Profile>>() {}.type
            ) ?: emptyList()
            _subscriptions.value = gson.fromJson<List<Subscription>>(
                prefs.getString(KEY_SUBS, null),
                object : TypeToken<List<Subscription>>() {}.type
            ) ?: emptyList()
            _settings.value = try {
                gson.fromJson(prefs.getString(KEY_SETTINGS, null), AppSettings::class.java) ?: AppSettings()
            } catch (_: Exception) {
                AppSettings()
            }
            val savedSelected = prefs.getString(KEY_SELECTED, null)
            _selectedId.value = savedSelected?.takeIf { id -> _profiles.value.any { it.id == id } }
                ?: _profiles.value.firstOrNull()?.id
        }
    }

    fun selectedProfile(): Profile? {
        val id = _selectedId.value
        return _profiles.value.firstOrNull { it.id == id } ?: _profiles.value.firstOrNull()
    }

    // ───────────── profiles ─────────────

    fun addProfiles(newProfiles: List<Profile>) {
        if (newProfiles.isEmpty()) return
        synchronized(lock) {
            val merged = _profiles.value.toMutableList()
            newProfiles.forEach { p ->
                val idx = merged.indexOfFirst { it.id == p.id }
                if (idx >= 0) merged[idx] = p else merged.add(p)
            }
            _profiles.value = merged
            persistProfiles()
            if (_selectedId.value == null || merged.none { it.id == _selectedId.value }) {
                _selectedId.value = merged.firstOrNull()?.id
                prefs.edit().putString(KEY_SELECTED, _selectedId.value).apply()
            }
        }
    }

    fun replaceSubscriptionProfiles(subscriptionId: String, list: List<Profile>) {
        synchronized(lock) {
            val kept = _profiles.value.filter { it.subscriptionId != subscriptionId }
            val merged = kept + list.map { it.copy(subscriptionId = subscriptionId, ping = -1L, updatedAt = System.currentTimeMillis()) }
            _profiles.value = merged
            persistProfiles()
            if (_selectedId.value == null || merged.none { it.id == _selectedId.value }) {
                _selectedId.value = merged.firstOrNull()?.id
                prefs.edit().putString(KEY_SELECTED, _selectedId.value).apply()
            }
        }
    }

    fun updateProfile(profile: Profile) {
        synchronized(lock) {
            val list = _profiles.value.toMutableList()
            val idx = list.indexOfFirst { it.id == profile.id }
            if (idx >= 0) list[idx] = profile else list.add(profile)
            _profiles.value = list
            persistProfiles()
        }
    }

    fun deleteProfile(id: String) {
        synchronized(lock) {
            val list = _profiles.value.filter { it.id != id }
            _profiles.value = list
            persistProfiles()
            if (_selectedId.value == id) {
                _selectedId.value = list.firstOrNull()?.id
                prefs.edit().putString(KEY_SELECTED, _selectedId.value).apply()
            }
        }
    }

    fun removeInvalidProfiles(): Int {
        synchronized(lock) {
            val valid = _profiles.value.filter { it.isValid() }
            val removed = _profiles.value.size - valid.size
            if (removed > 0) {
                _profiles.value = valid
                persistProfiles()
                if (valid.none { it.id == _selectedId.value }) {
                    _selectedId.value = valid.firstOrNull()?.id
                    prefs.edit().putString(KEY_SELECTED, _selectedId.value).apply()
                }
            }
            return removed
        }
    }

    fun selectProfile(id: String) {
        _selectedId.value = id
        if (::prefs.isInitialized) prefs.edit().putString(KEY_SELECTED, id).apply()
    }

    fun setPing(id: String, ping: Long) {
        synchronized(lock) {
            val list = _profiles.value.map { if (it.id == id) it.copy(ping = ping) else it }
            _profiles.value = list
            persistProfiles()
        }
    }

    fun setPinging(id: String, active: Boolean) {
        _pinging.value = if (active) _pinging.value + id else _pinging.value - id
    }

    private fun Profile.isValid(): Boolean = when (protocol) {
        ProtocolType.JSON -> rawJson.isNotBlank()
        ProtocolType.WIREGUARD -> privateKey.isNotBlank() && peerPublicKey.isNotBlank() && host.isNotBlank() && port > 0
        else -> host.isNotBlank() && port > 0 && (uuid.isNotBlank() || password.isNotBlank() || protocol == ProtocolType.SOCKS || protocol == ProtocolType.HTTP)
    }

    // ───────────── subscriptions ─────────────

    fun addSubscription(sub: Subscription) {
        synchronized(lock) {
            _subscriptions.value = _subscriptions.value + sub
            persistSubs()
        }
    }

    fun updateSubscription(sub: Subscription) {
        synchronized(lock) {
            _subscriptions.value = _subscriptions.value.map { if (it.id == sub.id) sub else it }
            persistSubs()
        }
    }

    fun deleteSubscription(id: String) {
        synchronized(lock) {
            _subscriptions.value = _subscriptions.value.filter { it.id != id }
            persistSubs()
            val list = _profiles.value.filter { it.subscriptionId != id }
            _profiles.value = list
            persistProfiles()
            if (list.none { it.id == _selectedId.value }) {
                _selectedId.value = list.firstOrNull()?.id
                prefs.edit().putString(KEY_SELECTED, _selectedId.value).apply()
            }
        }
    }

    // ───────────── settings ─────────────

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        synchronized(lock) {
            val next = transform(_settings.value)
            _settings.value = next
            if (::prefs.isInitialized) prefs.edit().putString(KEY_SETTINGS, gson.toJson(next)).apply()
        }
    }

    private fun persistProfiles() {
        if (::prefs.isInitialized) prefs.edit().putString(KEY_PROFILES, gson.toJson(_profiles.value)).apply()
    }

    private fun persistSubs() {
        if (::prefs.isInitialized) prefs.edit().putString(KEY_SUBS, gson.toJson(_subscriptions.value)).apply()
    }
}
