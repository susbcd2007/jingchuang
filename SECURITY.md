# 安全政策 · Security Policy

## 支持的版本

| 平台 | 版本 | 安全更新支持 |
| :--- | :--- | :--- |
| **Windows** | `2.8.x` | ✅ 支持 |
| **macOS** | `1.0.x` | ✅ 支持 |
| **Android** | `1.0.x` | ✅ 支持 |
| **iOS** | `1.0.x` | ✅ 支持 |
| Windows 旧版 | `< 2.8` | ❌ 不再维护 |

## 全平台安全目标与边界

净窗（JingChuang）的核心安全目标是防止受控应用或整机隧道在隔离会话期间绕过指定代理发生直连外网、IPv6、DNS 或 WebRTC UDP 泄露：

- **Windows（`src/`）**：独立提权守护进程写入按程序完整路径匹配的 WFP 阻断规则，会话结束自动撤销；主界面、中转与受控应用严格以普通用户权限运行；多路线凭据通过 Windows DPAPI（`DataProtectionScope.CurrentUser`）加密存储在 `%LOCALAPPDATA%\JingChuang-Residential\profiles.v2.dpapi`。
- **macOS（`macos/`）**：按需提权 CLI 助手创建 `utun` + 挂载高优先级 `pf` 锚点 `com.apple/000.jingchuang`（不写入 `/Library/LaunchDaemons`），临时规则与恢复快照仅存放在 root `0700` 目录 `/var/run/jingchuang/`，黑洞熔断自动清空相关状态表；凭据存入原生 macOS Keychain。
- **Android（`android/`）**：`VpnService` + `hev-socks5-tunnel` 2.21.0 原生内核 + 每会话随机 RFC 1929 本机回环认证 + 阻断出站 TCP 853 (DoT) 与非虚拟 DNS TCP 53；凭据通过 Android Keystore（AES-256-GCM + Profile ID AAD）硬件加密，强制 `allowBackup="false"` 与 `usesCleartextTraffic="false"`。
- **iOS（`ios/`）**：`NEPacketTunnelProvider` + `Tun2SocksKit` 5.20.0 + 非阻塞事件驱动本地中转 + 阻断出站 TCP 853/53；凭据通过 iOS Keychain 动态共享组与 `passwordReference` 安全交接。
- **已知边界**：
  1. 直连上游住宅代理时，上游网关可观测到你本机宽带/蜂窝网络的公网 IP；普通 SOCKS5（RFC 1929）与 HTTP Basic 代理认证本身为明文传输，请仅连接你信任的网关。
  2. 在桌面端（Windows / macOS）以应用级隔离启动时，若目标应用的第三方插件主动拉起不在受控路径列表内的外部二进制程序，该外部子进程可能不受原应用路径防火墙规则约束（macOS 可叠加开启全机 `utun + pf` 隧道彻底兜底）。

## 报告安全漏洞

如果你发现了潜在的泄露绕过、防火墙/WFP/pf 规则缺陷、提权风险或凭据保护问题，请**不要**直接在公开 Issue 中披露利用细节。

请通过以下方式私下反馈：

- 使用 GitHub 仓库的 **Security → Report a vulnerability**（Private Vulnerability Reporting）提交报告；
- 报告中请尽量提供：操作系统与版本号、复现步骤、预期行为与实际观察结果（请务必先脱敏个人公网 IP 与账号密码）。

我们将在确认漏洞后尽快评估、修复并发布新版本。
