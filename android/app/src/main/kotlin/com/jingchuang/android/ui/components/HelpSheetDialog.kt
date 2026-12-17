package com.jingchuang.android.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@Composable
fun HelpSheetDialog(
    onDismiss: () -> Unit,
    onOpenSystemVpnSettings: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text("净窗 Android 使用与防泄露指南", fontWeight = FontWeight.Bold)
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                HelpSection(
                    title = "1. 三合一防泄露架构",
                    body = "• 全机防泄露 VPN：所有应用流量经 hev-socks5-tunnel 进入本机回环中转，强制 Cloudflare DoH（1.1.1.1:443），彻底屏蔽 IPv6 与 QUIC（UDP 443）。\n" +
                        "• 按 App 精准隔离：可在「应用分流」选择仅隔离 Chrome / Claude / ChatGPT 等应用，国内日常应用直连不受影响。\n" +
                        "• 免 VPN 隔离浏览器：通过 AndroidX WebKit ProxyController 独占代理（不支持时 Fail-Closed 拒载），自动同步出口地区时区/语言并默认屏蔽 WebRTC，关闭即清空全部无痕数据。"
                )
                HorizontalDivider()
                HelpSection(
                    title = "2. 切网与 15 秒漂移黑洞熔断（Kill Switch）",
                    body = "允许手机同时开启 Wi-Fi 与 5G。隧道建立时会锁定当前物理网口，运行中每 15 秒校验 Cloudflare 与 STUN 公网 UDP 出口。一旦发生 Wi-Fi↔5G 切网、网关中断或出口漂移，净窗将保持 VPN 占位并立即切断全部转发，绝不回退本机真实网络。"
                )
                HorizontalDivider()
                HelpSection(
                    title = "3. 系统「始终开启 VPN」与国产 ROM 保活",
                    body = "• 全机模式下，建议前往系统 VPN 设置为「净窗」开启「始终开启 VPN」及「阻止未使用 VPN 的连接」，达到内核级零泄露。\n" +
                        "• 在小米 HyperOS / 华为 HarmonyOS / OPPO ColorOS / vivo OriginOS 上，建议在系统电池设置中将净窗设为「无限制」并在多任务界面加锁，防止后台休眠被系统误杀。"
                )
                HorizontalDivider()
                HelpSection(
                    title = "4. 凭据安全边界",
                    body = "代理密码通过 Android Keystore（AES-256-GCM）硬件级加密保存，禁止系统云备份；更换代理地址、端口或用户名时强制要求重输密码，杜绝旧密码误发。"
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("知道了", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(
                onClick = {
                    onDismiss()
                    onOpenSystemVpnSettings()
                }
            ) {
                Text("打开系统 VPN 设置")
            }
        }
    )
}

@Composable
private fun HelpSection(title: String, body: String) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary
        )
        Text(
            text = body,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
