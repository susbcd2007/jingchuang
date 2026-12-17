# 净窗 Android 1.0

面向 **Android 10+（API 29 – API 35）** 的三合一原生防泄露住宅专线隧道、按 App 精准隔离与免 VPN 无痕浏览器应用，完整延续 Windows 桌面版「净窗 2.7」与「净窗 iOS 1.0」的核心零泄露安全理念。

---

## 核心特性与架构

### 1. 三合一防泄露形态
- **系统级防泄露 VPN 隧道（`JingVpnService` + `hev-socks5-tunnel` 2.21.0 原生内核）**：
  - 与净窗 iOS 同源的低内存 C/lwIP TUN 协议栈（官方预编译 `arm64-v8a` / `armeabi-v7a` / `x86_64`，`arm64-v8a` 已满足 Android 15+ 16 KB 页对齐要求）；
  - 出站连接通过 `VpnService.protect()` + `Network.bindSocket()` 双重绑定锁定物理网口，彻底消除 TUN 路由环路；
  - 捕获全部 IPv6 流量并在本地中转统一拒收 `ATYP=4`，重定向系统 DNS 至虚拟地址 `10.8.0.53` 并强制经代理走 **Cloudflare DoH (`1.1.1.1:443`)**，对 AAAA / HTTPS / SVCB 返回干净空应答；
  - 严格拦截 QUIC（UDP 443）与非白名单 UDP；住宅 SOCKS5 专线支持按需开启 **12 个主流 STUN 服务器受控公网 UDP（RFC 1928 `UDP ASSOCIATE` + RFC 5389 公网 IP 实时核验）**；
  - **切网与 15 秒漂移黑洞熔断（Kill Switch）**：允许日常同时开启 Wi-Fi 与 5G，但隧道运行期间一旦发生 Wi-Fi↔5G 切网、物理网口断链、接口 IP 变更或每 15 秒巡检发现出口漂移/UDP 不一致，**保持 VPN 占位但立即切断全部转发并推送高优告警通知，绝不回退本机真实网络**。
- **Android 独占「按应用精准隔离」**：
  - 支持 **全机保护**、**仅隔离指定应用（白名单）** 与 **全局排除指定应用（黑名单）** 三态自由切换；
  - 内置常见海外浏览器与 AI 客户端（Chrome、Claude、ChatGPT、Edge、Firefox、Brave、X、Telegram、Discord 等）一键快捷勾选，让微信、支付宝与本地银行等国内应用保持完全不受影响。
- **免 VPN 内置无痕隔离浏览器（Fail-Closed）**：
  - 独立进程内 `LocalRelayServer`（严格 HTTPS 443 + Cloudflare DoH + 15 秒出口漂移熔断）配合 `androidx.webkit.ProxyController` 独占接管 WebView 代理；
  - **Fail-Closed 保护**：若少数精简版 ROM 的系统 WebView 不支持 `PROXY_OVERRIDE`，直接报错拒载，绝不降级直连；
  - 借助 `WebViewCompat.addDocumentStartJavaScript` 在页面最早期自动注入出口地区时区（含 Virginia → `America/New_York` 按州校正）与首选语言，默认严格屏蔽 `RTCPeerConnection` 与媒体/定位权限，每次启停彻底清空 Cookie、Cache 与 WebStorage，支持一键 WebRTC 测漏。

### 2. 多组代理路线与硬件级加密存储
- 主推 **住宅 SOCKS5 专线**：强制标准公网 IPv4、强制 RFC 1929 用户名密码认证（绝不接受降级为无认证）、支持多组路线一键切换；
- 兼容 **通用 SOCKS5** 与 **通用 HTTP CONNECT** 代理；
- 敏感密码采用 **Android Keystore + AES-256-GCM**（随机 12 字节 IV + Profile ID AAD 认证绑定）硬件级加密保存于 `noBackupFilesDir`，清单强制 `allowBackup="false"` 与 `usesCleartextTraffic="false"`，绝不明文落盘或上传云备份；
- 延续桌面版防误发规则：更换代理地址、端口、协议或账号时强制重新输入密码。

---

## 与 Windows 净窗 2.7 / iOS 1.0 全平台对照

| 安全能力 | Windows 净窗 2.7 | 净窗 iOS 1.0 | 净窗 Android 1.0 |
| --- | --- | --- | --- |
| 住宅 SOCKS5（RFC 1929 防降级 + ATYP=1） | 支持 | 支持（多路线） | **1:1 完整复刻（多路线）** |
| 加密 DNS（Cloudflare `1.1.1.1:443` DoH） | 支持 | 支持 | **1:1 完整复刻（虚拟 DNS `10.8.0.53`）** |
| 出口三方基线 + 15 秒巡检 + 时区校正 | 支持 | 支持 | **1:1 完整复刻** |
| 切网 / 漂移防漏保护 | 撤销中转 + 终止进程 | 严格黑洞熔断 | **严格黑洞熔断 + 切网监听 + 系统 Always-on VPN** |
| 按 App 精准分流隔离 | 指定程序路径启动 | 仅全机 VPN | **原生支持（全机 / 仅隔离指定 App / 排除指定 App）** |
| 受控公网 STUN UDP（12 个白名单） | WFP + 回环中转 | TUN + UDP ASSOCIATE | **TUN + `protect()` + UDP ASSOCIATE 实时核验** |
| 免 VPN 隔离浏览器 | Chrome 临时无痕副本 | `WKWebsiteDataStore` | **`ProxyController` Fail-Closed + 早期脚本注入** |
| 凭据硬件加密 | Windows DPAPI | iOS Keychain | **Android Keystore（AES-256-GCM）** |

---

## 目录结构

```text
净窗Android/
├── jing-core/                           # 纯 Kotlin 核心引擎（脱离 Android 框架，含 7 组 JVM 单元测试）
├── app/                                 # Android Compose Material 3 主应用 + JingVpnService + 隔离浏览器
│   └── libs/hev-socks5-tunnel-2.21.0.aar # 官方预编译低内存 TUN 原生协议栈（含 SHA-256 核验）
├── scripts/
│   ├── build-apk.ps1                    # Windows 一键本地测试、编译与出包脚本
│   └── verify-project.ps1               # 本地静态安全与 APK 签名/架构核验脚本
├── .github/workflows/android-build.yml  # GitHub Actions 自动单测并构建 Debug/Release APK
└── dist/                                # 本地编译产出目录（gitignored）
```

---

## 真机安装与最佳防泄露配置

1. **侧载安装**：将编译产出的 `dist/JingChuang-Android-v1.0.0-release.apk` 复制到安卓手机（Android 10+）点击安装。
2. **添加住宅专线**：打开「净窗」→ 进入 **代理路线** → 点击右下角 **新增路线**，填写你的住宅 SOCKS5 网关公网 IPv4、端口、账号与密码并加密保存。
3. **自检与出口核验**：回到 **控制中心** → 点击 **本机自检** 核验策略、DoH、STUN、Keystore 与原生内核；再点击 **出口核验** 实测 IP123 + Cloudflare + DoH + STUN 一致性。
4. **选择保护模式**：
   - 若只想隔离 Chrome / Claude / ChatGPT，前往 **应用分流** → 选择 **仅隔离指定应用** → 一键勾选目标应用；
   - 若需要全机绝对零泄露，保持 **全机保护**，并点击控制中心底部的系统设置入口，为「净窗」开启 **始终开启 VPN** 与 **阻止未使用 VPN 的连接**（注意：在「仅隔离指定应用」模式下请勿开启系统的「阻止未使用 VPN 的连接」，否则未被选中的国内应用将无法联网）。
5. **国产 ROM 后台保活建议**：在小米 HyperOS / 华为 HarmonyOS / OPPO ColorOS / vivo OriginOS 上，请将「净窗」的电池优化设为 **无限制** 并在最近任务卡片中加锁，避免锁屏后后台 VPN 被系统清理。

---

## 本地编译与测试

本机无需修改系统全局 JDK 环境变量，直接运行脚本即可使用 `E:\android-dev` 便携工具链完成测试与出包：

```powershell
# 运行全部 jing-core 单元测试并编译 Debug + Release APK（输出至 dist/）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-apk.ps1

# 执行完整性、安全配置、AAR 校验与 APK 签名/ABI 核验
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-project.ps1
```

### GitHub Actions 自动正式签名（可选）
在仓库 **Settings → Secrets and variables → Actions** 中配置以下 4 项即可在云端自动产出正式签名 Release APK：
- `ANDROID_KEYSTORE_BASE64`（`.jks` / `.p12` 密钥库 Base64）
- `ANDROID_KEYSTORE_PASSWORD`
- `ANDROID_KEY_ALIAS`
- `ANDROID_KEY_PASSWORD`
