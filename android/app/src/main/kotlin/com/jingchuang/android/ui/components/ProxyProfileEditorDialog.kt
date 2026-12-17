package com.jingchuang.android.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.jingchuang.core.model.ProxyKind
import com.jingchuang.core.model.ProxyProfile
import com.jingchuang.core.model.UdpPolicyMode

@Composable
fun ProxyProfileEditorDialog(
    editing: ProxyProfile?,
    onDismiss: () -> Unit,
    onSave: (
        name: String,
        kind: ProxyKind,
        host: String,
        port: Int,
        username: String,
        passwordInput: String,
        udpMode: UdpPolicyMode,
        onResult: (error: String?) -> Unit
    ) -> Unit
) {
    var name by remember { mutableStateOf(editing?.name ?: "") }
    var kind by remember { mutableStateOf(editing?.kind ?: ProxyKind.RESIDENTIAL_SOCKS5) }
    var host by remember { mutableStateOf(editing?.host ?: "") }
    var portText by remember { mutableStateOf(editing?.port?.toString() ?: "") }
    var username by remember { mutableStateOf(editing?.username ?: "") }
    var password by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var udpMode by remember {
        mutableStateOf(
            editing?.effectiveUdpMode
                ?: if (kind == ProxyKind.RESIDENTIAL_SOCKS5) UdpPolicyMode.RESIDENTIAL_STUN else UdpPolicyMode.BLOCK_ALL
        )
    }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var isSaving by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = if (editing == null) "新增代理路线" else "编辑代理路线",
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (!errorMessage.isNullOrBlank()) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = errorMessage!!,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("路线名称") },
                    placeholder = { Text("如：美东弗吉尼亚住宅 1 号") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                Text("代理协议类型", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                    ProxyKind.entries.forEach { item ->
                        FilterChip(
                            selected = kind == item,
                            onClick = {
                                kind = item
                                if (!item.supportsControlledStunUdp) {
                                    udpMode = UdpPolicyMode.BLOCK_ALL
                                } else if (editing == null) {
                                    udpMode = if (item == ProxyKind.RESIDENTIAL_SOCKS5) {
                                        UdpPolicyMode.RESIDENTIAL_STUN
                                    } else {
                                        UdpPolicyMode.BLOCK_ALL
                                    }
                                }
                            },
                            label = { Text(item.shortBadge, fontSize = 12.sp) }
                        )
                    }
                }

                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it },
                    label = {
                        Text(if (kind.requiresStrictPublicIPv4Host) "住宅网关公网 IPv4" else "代理公网 IPv4 或域名")
                    },
                    placeholder = { Text(if (kind.requiresStrictPublicIPv4Host) "如 38.147.x.x" else "公网 IPv4 或域名") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii),
                    modifier = Modifier.fillMaxWidth()
                )
                Text(
                    text = if (kind.requiresStrictPublicIPv4Host) {
                        "住宅专线强制使用标准公网 IPv4，避免建连前触发系统 DNS 查询。"
                    } else {
                        "若填写公网域名，启动隧道前会通过绑定物理网口锁定公网 IPv4。"
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                OutlinedTextField(
                    value = portText,
                    onValueChange = { portText = it.filter { c -> c.isDigit() }.take(5) },
                    label = { Text("端口（1 - 65535）") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text(if (kind.requiresAuth) "用户名（必填）" else "用户名（无认证可留空）") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii),
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = {
                        Text(
                            when {
                                editing != null && editing.hasPassword -> "密码（留空保留原加密密码）"
                                kind.requiresAuth -> "密码（必填，Keystore 加密）"
                                else -> "密码（无认证可留空）"
                            }
                        )
                    },
                    singleLine = true,
                    visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { passwordVisible = !passwordVisible }) {
                            Icon(
                                imageVector = if (passwordVisible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                                contentDescription = if (passwordVisible) "隐藏密码" else "显示密码"
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )
                Text(
                    text = "防误发机制：更换网关地址、端口、协议或账号时必须重新输入密码。",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Spacer(Modifier.height(2.dp))
                Text("UDP 防漏策略", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    UdpPolicyMode.entries.forEach { mode ->
                        FilterChip(
                            selected = udpMode == mode,
                            enabled = kind.supportsControlledStunUdp || mode == UdpPolicyMode.BLOCK_ALL,
                            onClick = { udpMode = mode },
                            label = {
                                Text(
                                    text = if (mode == UdpPolicyMode.BLOCK_ALL) "拦截全部 UDP" else "受控 STUN UDP",
                                    fontSize = 12.sp
                                )
                            }
                        )
                    }
                }
                Text(
                    text = if (kind.supportsControlledStunUdp) udpMode.detailText else "HTTP CONNECT 代理不支持 UDP 转发，已自动锁定为严格拦截全部 UDP。",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            Button(
                enabled = !isSaving,
                onClick = {
                    errorMessage = null
                    val portNum = portText.trim().toIntOrNull()
                    if (portNum == null || portNum !in 1..65535) {
                        errorMessage = "端口须为 1 到 65535 之间的整数。"
                        return@Button
                    }
                    isSaving = true
                    onSave(
                        name,
                        kind,
                        host,
                        portNum,
                        username,
                        password,
                        if (kind.supportsControlledStunUdp) udpMode else UdpPolicyMode.BLOCK_ALL
                    ) { err ->
                        isSaving = false
                        if (err != null) {
                            errorMessage = err
                        }
                    }
                }
            ) {
                Text(if (isSaving) "保存中…" else "加密保存", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(enabled = !isSaving, onClick = onDismiss) { Text("取消") }
        }
    )
}
