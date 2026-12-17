<div align="center">

<img src="docs/assets/logo.svg" alt="JingChuang Logo" width="84" height="84" />

# 净窗 · JingChuang

**面向 Windows · macOS · Android · iOS 的全平台零泄露住宅专线隔离客户端**

围绕纯住宅 SOCKS5 专线直连、内核级防泄露隔离、全链路 Cloudflare DoH、受控公网 STUN UDP、地区时区语言对齐与 15 秒持续双核验熔断（Kill Switch），覆盖桌面端与移动端四大原生平台。

**简体中文** · [English](README_EN.md)

[![Windows CI](https://github.com/susbcd2007/jingchuang/actions/workflows/ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/ci.yml)
[![Android CI](https://github.com/susbcd2007/jingchuang/actions/workflows/android-ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/android-ci.yml)
[![macOS CI](https://github.com/susbcd2007/jingchuang/actions/workflows/macos-ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/macos-ci.yml)
[![iOS CI](https://github.com/susbcd2007/jingchuang/actions/workflows/ios-ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/ios-ci.yml)
[![Release](https://img.shields.io/github/v/release/susbcd2007/jingchuang?color=006B60&label=Release)](https://github.com/susbcd2007/jingchuang/releases/latest)
[![License](https://img.shields.io/github/license/susbcd2007/jingchuang?color=006B60)](LICENSE)

<br />

<img src="docs/assets/screenshot-main.png" alt="净窗 Windows 2.8 主界面预览" width="680" />

</div>

---

## 全平台下载（Releases）

前往 [GitHub Releases](https://github.com/susbcd2007/jingchuang/releases/latest) 直接下载对应平台安装包，并使用 `SHA256SUMS.txt` 核验完整性：

| 平台 | 版本 | 推荐下载文件 | 运行要求 | 详细文档 |
| :--- | :--- | :--- | :--- | :--- |
| **Windows x64** | `v2.8.0` | `JingChuang-v2.8.0-Windows-x64-Setup.exe`（图形化安装程序，免安装期 UAC）<br/>`JingChuang-v2.8.0-Windows-x64-Portable.exe`（便携单文件） | Windows 10 / 11 x64<br/>.NET Framework 4.8（系统内置） | 本页下方 |
| **macOS** | `v1.0.0` | `JingChuang-macOS-v1.0.0-Universal.dmg`（Apple Silicon + Intel 通用） | macOS 14.0+（免付费证书 / 免关 SIP） | [macos/README.md](macos/README.md) |
| **Android** | `v1.0.0` | `JingChuang-Android-v1.0.0-release.apk`（含三大 ABI `.so` 正式签名） | Android 10 – 15（API 29–35，满足 16 KB 页对齐） | [android/README.md](android/README.md) |
| **iOS** | `v1.0.0` | `JingChuang-iOS-v1.0.0-Full-Unsigned.ipa`（二合一全机 VPN + 隔离浏览器）<br/>`JingChuang-iOS-v1.0.0-Lite-Unsigned.ipa`（免 VPN 隔离浏览器轻量版） | iOS 17.0+（个人证书 / 全能签 / 轻松签 / 巨魔） | [ios/README.md](ios/README.md) |

---

## 全平台防泄露能力矩阵

| 安全与隔离能力 | Windows `2.8` | macOS `1.0` | Android `1.0` | iOS `1.0` |
| :--- | :--- | :--- | :--- | :--- |
| **多组代理路线**（主推住宅 SOCKS5 + 通用 SOCKS5 / HTTP） | ✅ 最多 32 组 | ✅ 多路线 | ✅ 多路线 | ✅ 多路线 |
| **物理网卡绑定防环路** | `IP_UNICAST_IF` + `GetBestRoute2` | `IP_BOUND_IF` + 主机直连路由 | `VpnService.protect()` + `bindSocket()` | `NEPacketTunnelNetworkSettings` 排除网关 |
| **内核级防泄露阻断** | Windows WFP 守护进程 | `utun` + `hev-socks5-tunnel` + `pf`（`com.apple/000.jingchuang`） | `VpnService` + `hev-socks5-tunnel` 2.21.0 | `NEPacketTunnelProvider` + `Tun2SocksKit` 5.20.0 |
| **全链路加密 DNS（Cloudflare DoH `1.1.1.1:443`）** | ✅ 仅 `ATYP=1` 公网 IPv4 | ✅ `10.8.0.53` + 全量 53 透明劫持 + 阻断 DoT 853 | ✅ `10.8.0.53` + 阻断 DoT 853 / 非虚拟 TCP 53 | ✅ `10.8.0.53` + 阻断 DoT 853 / 非虚拟 TCP 53 |
| **受控公网 STUN UDP（12 组白名单 + 出口一致核验）** | ✅ WFP 回环段 + `UDP ASSOCIATE` | ✅ TUN + `UDP ASSOCIATE` | ✅ TUN + `UDP ASSOCIATE` | ✅ TUN + `UDP ASSOCIATE` |
| **独立无痕隔离浏览器 / 时区语言对齐** | Chrome / Edge 无痕副本 + 匿名管道 CDP | Chrome / Edge 匿名管道 CDP + 内置 `WKWebView` | 内置 `ProxyController` Fail-Closed WebView | 内置 `WKWebsiteDataStore.proxyConfigurations` |
| **应用级隔离** | Chrome / Edge / Codex / Antigravity / Claude / `curl` / WinSCP / **自定义 `.exe`** | Chrome / Edge / AI 桌面端 / **自定义 `.app`** | **原生按 App 分流**（全机 / 仅隔离指定 / 全局排除） | 全机 VPN + 免 VPN 独立容器 |
| **15 秒双核验与故障熔断（Kill Switch）** | ✅ 切断中转 + 结束作业 + 撤销规则 | ✅ 黑洞 `pf` + 清状态表 + 唤醒复检 | ✅ 严格黑洞熔断 + Doze 唤醒复检 | ✅ 严格黑洞熔断 + 锁屏唤醒复检 |
| **凭据硬件 / 账户级加密** | Windows DPAPI（`CurrentUser`） | macOS Keychain | Android Keystore（AES-256-GCM） | iOS Keychain（动态共享组 + `passwordReference`） |

---

## 仓库目录结构

```text
jingchuang/
├── src/                  # Windows 2.8 纯 C# (.NET Framework 4.8) 零依赖主程序源码
├── installer/            # Windows 原生图形化安装与卸载程序源码 (Setup.cs)
├── tests/                # Windows 离线自动化测试套件 (Checks.cs, 389 项用例)
├── docs/assets/          # 品牌图标与界面截图
├── android/              # Android 1.0 (Kotlin + Jetpack Compose + hev-socks5-tunnel 2.21.0)
├── macos/                # macOS 1.0 (SwiftUI + AppKit + JingTunnelHelper + pf + Universal hev)
├── ios/                  # iOS 1.0 (SwiftUI + NEPacketTunnelProvider + Tun2SocksKit 5.20.0)
└── .github/workflows/    # Windows / Android / macOS / iOS 四端独立自动化 CI 工作流
```

---

## Windows 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-empty.png" alt="首次启动未配置状态" />
      <br />
      <sub><b>首次启动</b>：默认不含任何代理凭据，界面简洁无常驻干扰</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/screenshot-proxy.png" alt="多路线代理管理弹窗" />
      <br />
      <sub><b>代理路线管理</b>：支持多组住宅 SOCKS5 / 通用 SOCKS5 / HTTP 路线，DPAPI 加密保存</sub>
    </td>
  </tr>
</table>

---

## 核心隔离架构（以 Windows 为例）

```mermaid
flowchart LR
    App["受控应用 (Chrome / Edge / AI 桌面端 / 自定义 .exe)"] -->|"127.0.0.1 受限端口 + PID 归属校验"| Relay["净窗本地中转 (HTTP / SOCKS5 / STUN UDP)"]
    App -.->|"直连外网 / IPv6 / DNS 53 / 非白名单 UDP"| WFP["Windows WFP 内核拦截"]
    Relay -->|"RFC 8484 DoH (1.1.1.1)"| NIC["唯一物理网卡绑定 (IP_UNICAST_IF)"]
    Relay -->|"ATYP=1 公网 IPv4 + 认证"| NIC
    NIC -->|"住宅 SOCKS5 / 通用代理 (TCP & UDP ASSOCIATE)"| Gateway["代理网关"]
    Gateway --> Internet["目标公网服务"]
    Watch["每 15 秒出口双核验与熔断监控"] -.->|"异常立即断流并撤销 WFP 规则"| Relay
```

---

## 各平台快速编译与测试

### Windows（无需 Visual Studio 或外部 NuGet 包）
```powershell
# 编译单文件主程序（输出至仓库根目录 净窗.exe）
powershell -ExecutionPolicy Bypass -File .\src\build.ps1

# 编译一键图形化安装程序（输出至 dist\净窗-Windows-v2.8.0-安装程序.exe，安装全程免 UAC）
powershell -ExecutionPolicy Bypass -File .\installer\build-installer.ps1

# 编译并运行离线自动化测试套件（无需 UAC 或外网）
powershell -ExecutionPolicy Bypass -File .\src\build.ps1 -Tests
.\tests\Checks.exe
.\tests\Checks.exe --relay
.\tests\Checks.exe --udp-relay
.\tests\Checks.exe --job
```

### Android（JDK 17 + Android SDK 35）
```bash
cd android
./gradlew :jing-core:test :app:assembleRelease --no-daemon
```
详见 [android/README.md](android/README.md)。

### macOS（Xcode 16+ & XcodeGen）
```bash
cd macos
swift test --package-path Packages/JingCore
./scripts/build-dmg.sh
```
详见 [macos/README.md](macos/README.md)（首次打开 Ad-Hoc 签名包需运行 `xattr -dr com.apple.quarantine "/Applications/JingChuang.app"`）。

### iOS（Xcode 16+ & XcodeGen，或直接通过 GitHub Actions 云构建）
```bash
cd ios
swift test --package-path Packages/JingCore
xcodegen generate
```
详见 [ios/README.md](ios/README.md)。

---

## 安全模型、贡献与许可

- **安全政策**：阅读 [SECURITY.md](SECURITY.md) 了解四端安全边界、凭据加密方式与漏洞私下上报渠道。
- **更新日志与贡献**：详见 [CHANGELOG.md](CHANGELOG.md) 与 [CONTRIBUTING.md](CONTRIBUTING.md)。
- **开源许可**：本项目全部四端代码均基于 [MIT License](LICENSE) 开源。

> **免责声明**：本工具仅用于网络隔离测试、隐私保护与合法合规的研发调试场景。使用本工具时请遵守所在国家/地区的法律法规以及目标服务的使用条款，开发者不对任何滥用行为承担责任。
