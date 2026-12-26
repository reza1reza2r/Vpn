package com.reza.vpn.vpn

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update

object VpnController {
    enum class Phase { DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING }

    data class State(
        val phase: Phase = Phase.DISCONNECTED,
        val connectedAt: Long = 0L,
        val upload: Long = 0L,
        val download: Long = 0L,
        val profileName: String = "",
        val error: String? = null,
        val logs: List<String> = emptyList()
    ) {
        val isConnected: Boolean get() = phase == Phase.CONNECTED
        val isBusy: Boolean get() = phase == Phase.CONNECTING || phase == Phase.DISCONNECTING
    }

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state

    fun start(context: Context) {
        val s = _state.value
        if (s.phase == Phase.CONNECTED || s.phase == Phase.CONNECTING) return
        _state.update { it.copy(phase = Phase.CONNECTING, error = null, upload = 0, download = 0) }
        val app = context.applicationContext
        val intent = Intent(app, RezaVpnService::class.java).setAction(RezaVpnService.ACTION_START)
        try {
            ContextCompat.startForegroundService(app, intent)
        } catch (e: Exception) {
            _state.update { it.copy(phase = Phase.DISCONNECTED, error = e.message ?: e.javaClass.simpleName) }
        }
    }

    fun stop(context: Context) {
        val app = context.applicationContext
        if (_state.value.phase == Phase.DISCONNECTED) return
        _state.update { it.copy(phase = Phase.DISCONNECTING) }
        try {
            app.startService(Intent(app, RezaVpnService::class.java).setAction(RezaVpnService.ACTION_STOP))
        } catch (e: Exception) {
            _state.update { it.copy(phase = Phase.DISCONNECTED) }
        }
    }

    fun onConnected(profileName: String, at: Long) {
        _state.update {
            it.copy(phase = Phase.CONNECTED, connectedAt = at, profileName = profileName, error = null)
        }
    }

    fun onDisconnected() {
        _state.update {
            it.copy(phase = Phase.DISCONNECTED, connectedAt = 0L, upload = 0, download = 0)
        }
    }

    fun onError(message: String) {
        _state.update { it.copy(phase = Phase.DISCONNECTED, error = message) }
    }

    fun addTraffic(uplink: Long, downlink: Long) {
        if (uplink == 0L && downlink == 0L) return
        _state.update { it.copy(upload = it.upload + uplink, download = it.download + downlink) }
    }

    fun log(line: String) {
        if (line.isBlank()) return
        _state.update { s ->
            val next = (s.logs + line).takeLast(400)
            s.copy(logs = next)
        }
    }

    fun clearLogs() {
        _state.update { it.copy(logs = emptyList()) }
    }
}
