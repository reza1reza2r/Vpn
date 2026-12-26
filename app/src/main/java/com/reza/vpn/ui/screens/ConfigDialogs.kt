package com.reza.vpn.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.reza.vpn.data.Profile
import com.reza.vpn.data.ProtocolType
import com.reza.vpn.ui.components.PlainFieldBox
import com.reza.vpn.ui.components.RezaSwitch
import com.reza.vpn.ui.components.SelectorText
import com.reza.vpn.ui.theme.CardAlt
import com.reza.vpn.ui.theme.Accent
import com.reza.vpn.ui.theme.RedAccent
import com.reza.vpn.ui.theme.TextPrimary
import com.reza.vpn.ui.theme.TextSecondary

@Composable
private fun DialogShell(
    title: String,
    onDismiss: () -> Unit,
    content: @Composable () -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Box(modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp)) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 620.dp)
                    .clip(RoundedCornerShape(22.dp))
                    .background(CardAlt)
                    .border(1.dp, Color(0xFF2C333A), RoundedCornerShape(22.dp))
                    .padding(18.dp)
                    .verticalScroll(rememberScrollState())
            ) {
                Text(text = title, color = TextPrimary, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(14.dp))
                content()
            }
        }
    }
}

@Composable
private fun DialogButtons(
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
    confirmEnabled: Boolean = true
) {
    Spacer(Modifier.height(18.dp))
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(10.dp))
                .clickable(onClick = onDismiss)
                .padding(horizontal = 14.dp, vertical = 10.dp)
        ) {
            Text("Cancel", color = TextSecondary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
        }
        Spacer(Modifier.width(8.dp))
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(10.dp))
                .background(if (confirmEnabled) Color.White else Color(0xFF2B3036))
                .clickable(enabled = confirmEnabled, onClick = onConfirm)
                .padding(horizontal = 18.dp, vertical = 10.dp)
        ) {
            Text(
                confirmLabel,
                color = if (confirmEnabled) Color(0xFF0B0D10) else TextSecondary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

@Composable
private fun EditField(label: String, value: String, onChange: (String) -> Unit, placeholder: String = "") {
    Column(Modifier.fillMaxWidth().padding(bottom = 10.dp)) {
        Text(label, color = TextSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
        Spacer(Modifier.height(5.dp))
        PlainFieldBox(value = value, onValueChange = onChange, placeholder = placeholder)
    }
}

@Composable
fun AddSubscriptionDialog(
    onDismiss: () -> Unit,
    onAdd: (String, String) -> Unit
) {
    var name by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("") }
    DialogShell(title = "Add Subscription", onDismiss = onDismiss) {
        EditField("Name", name, { name = it }, "Sub_1")
        EditField("Subscription URL", url, { url = it }, "https://example.com/sub")
        DialogButtons(
            confirmLabel = "Add",
            onDismiss = onDismiss,
            onConfirm = { onAdd(name, url) },
            confirmEnabled = url.isNotBlank()
        )
    }
}

@Composable
fun EditProfileDialog(
    initial: Profile?,
    onDismiss: () -> Unit,
    onSave: (Profile) -> Unit
) {
    var protocol by remember { mutableStateOf(initial?.protocol ?: ProtocolType.VLESS) }
    var name by remember { mutableStateOf(initial?.name ?: "") }
    var host by remember { mutableStateOf(initial?.host ?: "") }
    var port by remember { mutableStateOf(if ((initial?.port ?: 0) > 0) initial!!.port.toString() else "") }
    var uuid by remember { mutableStateOf(initial?.uuid ?: "") }
    var password by remember { mutableStateOf(initial?.password ?: "") }
    var username by remember { mutableStateOf(initial?.username ?: "") }
    var method by remember { mutableStateOf(initial?.method ?: "") }
    var alterId by remember { mutableStateOf((initial?.alterId ?: 0).toString()) }
    var flow by remember { mutableStateOf(initial?.flow ?: "") }
    var network by remember { mutableStateOf(initial?.network ?: "tcp") }
    var security by remember { mutableStateOf(initial?.security ?: "none") }
    var sni by remember { mutableStateOf(initial?.sni ?: "") }
    var hostHeader by remember { mutableStateOf(initial?.hostHeader ?: "") }
    var path by remember { mutableStateOf(initial?.path ?: "") }
    var serviceName by remember { mutableStateOf(initial?.serviceName ?: "") }
    var mode by remember { mutableStateOf(initial?.mode ?: "") }
    var authority by remember { mutableStateOf(initial?.authority ?: "") }
    var fingerprint by remember { mutableStateOf(initial?.fingerprint ?: "") }
    var publicKey by remember { mutableStateOf(initial?.publicKey ?: "") }
    var shortId by remember { mutableStateOf(initial?.shortId ?: "") }
    var spiderX by remember { mutableStateOf(initial?.spiderX ?: "") }
    var alpn by remember { mutableStateOf(initial?.alpn ?: "") }
    // v1.0.8: Xray-core v26 removed TLS allowInsecure; pcs (pinnedPeerCertSha256) and
    // vcn (verifyPeerCertByName) replace it in the TLSConfig schema.
    var pinnedCert by remember { mutableStateOf(initial?.pinnedPeerCertSha256 ?: "") }
    var verifyCertName by remember { mutableStateOf(initial?.verifyPeerCertByName ?: "") }
    var privateKey by remember { mutableStateOf(initial?.privateKey ?: "") }
    var peerPublicKey by remember { mutableStateOf(initial?.peerPublicKey ?: "") }
    var presharedKey by remember { mutableStateOf(initial?.presharedKey ?: "") }
    var localAddress by remember { mutableStateOf(initial?.localAddress ?: "") }
    var dns by remember { mutableStateOf(initial?.dns ?: "") }
    var mtu by remember { mutableStateOf((initial?.mtu ?: 1280).toString()) }
    var reserved by remember { mutableStateOf(initial?.reserved ?: "") }
    var keepalive by remember { mutableStateOf((initial?.keepalive ?: 0).toString()) }
    var rawJson by remember { mutableStateOf(initial?.rawJson ?: "") }
    var error by remember { mutableStateOf("") }

    val protocols = ProtocolType.entries.map { it.name }
    val networks = listOf("tcp", "ws", "grpc", "httpupgrade", "xhttp", "h2", "kcp")
    val securities = listOf("none", "tls", "reality")

    DialogShell(title = if (initial == null) "Add manual config" else "Edit config", onDismiss = onDismiss) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Protocol", color = TextSecondary, fontSize = 13.sp, modifier = Modifier.weight(1f))
            SelectorText(
                value = protocol.name,
                options = protocols,
                onSelect = { selected ->
                    protocol = ProtocolType.fromName(selected)
                    if (protocol == ProtocolType.TROJAN && security == "none") security = "tls"
                }
            )
        }
        Spacer(Modifier.height(10.dp))

        EditField("Name", name, { name = it }, "My config")

        if (protocol == ProtocolType.JSON) {
            EditField("Raw Xray JSON config", rawJson, { rawJson = it }, "{ \"outbounds\": [...] }")
        } else {
            if (protocol != ProtocolType.WIREGUARD) {
                EditField("Address (host)", host, { host = it }, "example.com or 1.2.3.4")
                EditField("Port", port, { v -> port = v.filter { c -> c.isDigit() } }, "443")
            }
            when (protocol) {
                ProtocolType.VLESS -> {
                    EditField("UUID", uuid, { uuid = it })
                    EditField("Flow (optional)", flow, { flow = it }, "xtls-rprx-vision")
                    EditField("Encryption", method, { method = it }, "none")
                }
                ProtocolType.VMESS -> {
                    EditField("UUID", uuid, { uuid = it })
                    EditField("Alter ID", alterId, { v -> alterId = v.filter { c -> c.isDigit() } }, "0")
                    EditField("Cipher", method, { method = it }, "auto")
                }
                ProtocolType.TROJAN -> {
                    EditField("Password", password, { password = it })
                    EditField("Flow (optional)", flow, { flow = it })
                }
                ProtocolType.SHADOWSOCKS -> {
                    EditField("Method", method, { method = it }, "aes-256-gcm")
                    EditField("Password", password, { password = it })
                }
                ProtocolType.SOCKS, ProtocolType.HTTP -> {
                    EditField("Username", username, { username = it })
                    EditField("Password", password, { password = it })
                }
                ProtocolType.WIREGUARD -> {
                    EditField("PrivateKey", privateKey, { privateKey = it })
                    EditField("Peer PublicKey", peerPublicKey, { peerPublicKey = it })
                    EditField("PresharedKey (optional)", presharedKey, { presharedKey = it })
                    EditField("Local Address", localAddress, { localAddress = it }, "172.16.0.2/32")
                    EditField("DNS", dns, { dns = it }, "1.1.1.1")
                    EditField("Endpoint host", host, { host = it }, "1.2.3.4")
                    EditField("Endpoint port", port, { v -> port = v.filter { c -> c.isDigit() } }, "51820")
                    EditField("MTU", mtu, { v -> mtu = v.filter { c -> c.isDigit() } }, "1280")
                    EditField("Reserved (optional)", reserved, { reserved = it }, "1,2,3")
                    EditField("PersistentKeepalive (optional)", keepalive, { v -> keepalive = v.filter { c -> c.isDigit() } }, "25")
                }
                else -> Unit
            }

            if (protocol == ProtocolType.VLESS || protocol == ProtocolType.VMESS ||
                protocol == ProtocolType.TROJAN || protocol == ProtocolType.SHADOWSOCKS
            ) {
                Spacer(Modifier.height(4.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Network", color = TextSecondary, fontSize = 13.sp, modifier = Modifier.weight(1f))
                    SelectorText(network, networks, { network = it })
                }
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Security", color = TextSecondary, fontSize = 13.sp, modifier = Modifier.weight(1f))
                    SelectorText(security, securities, { security = it })
                }
                Spacer(Modifier.height(10.dp))
                EditField("SNI", sni, { sni = it })
                EditField("Host header (ws/http)", hostHeader, { hostHeader = it })
                EditField("Path", path, { path = it }, "/")
                EditField("Service name (grpc)", serviceName, { serviceName = it })
                EditField("Mode / authority (grpc/xhttp)", mode, { mode = it }, "gun / multi")
                EditField("Authority (optional)", authority, { authority = it })
                EditField("Fingerprint", fingerprint, { fingerprint = it }, "chrome")
                EditField("Reality PublicKey", publicKey, { publicKey = it })
                EditField("Reality ShortId", shortId, { shortId = it })
                EditField("Reality SpiderX", spiderX, { spiderX = it }, "/")
                EditField("ALPN", alpn, { alpn = it }, "h2,http/1.1")
                EditField("Cert pin SHA-256 (pcs, optional)", pinnedCert, { pinnedCert = it }, "64 hex chars, commas separate pins")
                EditField("Verify cert by name (vcn, optional)", verifyCertName, { verifyCertName = it }, "example.com")
            }
        }

        if (error.isNotBlank()) {
            Spacer(Modifier.height(8.dp))
            Text(error, color = RedAccent, fontSize = 12.5.sp)
        }

        DialogButtons(
            confirmLabel = "Save",
            onDismiss = onDismiss,
            onConfirm = {
                val base = initial ?: Profile()
                val portInt = port.toIntOrNull() ?: 0
                if (protocol == ProtocolType.JSON && rawJson.isBlank()) {
                    error = "Paste a JSON config first"
                } else if (protocol != ProtocolType.JSON && protocol != ProtocolType.WIREGUARD &&
                    (host.isBlank() || portInt <= 0)
                ) {
                    error = "Address and port are required"
                } else if (protocol == ProtocolType.WIREGUARD &&
                    (host.isBlank() || portInt <= 0 || privateKey.isBlank() || peerPublicKey.isBlank())
                ) {
                    error = "WireGuard needs endpoint, PrivateKey and PublicKey"
                } else {
                    val updated = base.copy(
                        name = name.ifBlank { "$host:$portInt" }.ifBlank { protocol.label },
                        protocol = protocol,
                        host = host.trim(),
                        port = portInt,
                        uuid = uuid.trim(),
                        password = password,
                        username = username,
                        method = method.trim(),
                        alterId = alterId.toIntOrNull() ?: 0,
                        flow = flow.trim(),
                        network = network,
                        security = security,
                        sni = sni.trim(),
                        hostHeader = hostHeader.trim(),
                        path = path,
                        serviceName = serviceName.trim(),
                        mode = mode.trim(),
                        authority = authority.trim(),
                        fingerprint = fingerprint.trim(),
                        publicKey = publicKey.trim(),
                        shortId = shortId.trim(),
                        spiderX = spiderX.trim(),
                        alpn = alpn.trim(),
                        pinnedPeerCertSha256 = pinnedCert.trim().takeIf { it.isNotEmpty() },
                        verifyPeerCertByName = verifyCertName.trim().takeIf { it.isNotEmpty() },
                        privateKey = privateKey.trim(),
                        peerPublicKey = peerPublicKey.trim(),
                        presharedKey = presharedKey.trim(),
                        localAddress = localAddress.trim(),
                        dns = dns.trim(),
                        mtu = mtu.toIntOrNull()?.takeIf { it > 0 } ?: 1280,
                        reserved = reserved.trim(),
                        keepalive = keepalive.toIntOrNull() ?: 0,
                        rawJson = rawJson.trim(),
                        updatedAt = System.currentTimeMillis()
                    )
                    onSave(updated)
                }
            }
        )
    }
}
