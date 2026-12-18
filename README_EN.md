<div align="center">

<img src="docs/assets/logo.svg" alt="JingChuang Logo" width="84" height="84" />

# JingChuang · 净窗

**Cross-Platform Anti-Leak Residential-SOCKS5 Isolation Suite for Windows, macOS, Android & iOS**

Native clients engineered around direct residential SOCKS5 routing, kernel/TUN anti-leak isolation, strict Cloudflare DNS-over-HTTPS (DoH), controlled public STUN UDP with exit parity checks, automatic region timezone/locale alignment, and a 15-second fail-closed Kill Switch.

[简体中文](README.md) · **English**

[![Windows CI](https://github.com/susbcd2007/jingchuang/actions/workflows/ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/ci.yml)
[![Android CI](https://github.com/susbcd2007/jingchuang/actions/workflows/android-ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/android-ci.yml)
[![macOS CI](https://github.com/susbcd2007/jingchuang/actions/workflows/macos-ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/macos-ci.yml)
[![iOS CI](https://github.com/susbcd2007/jingchuang/actions/workflows/ios-ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/ios-ci.yml)
[![Release](https://img.shields.io/github/v/release/susbcd2007/jingchuang?color=006B60&label=Release)](https://github.com/susbcd2007/jingchuang/releases/latest)
[![License](https://img.shields.io/github/license/susbcd2007/jingchuang?color=006B60)](LICENSE)

<br />

<img src="docs/assets/screenshot-main.png" alt="JingChuang Windows 2.8 Main Window" width="680" />

</div>

---

## Downloads (GitHub Releases)

Download prebuilt installers from [Releases](https://github.com/susbcd2007/jingchuang/releases/latest) and verify every file against `SHA256SUMS.txt`:

| Platform | Version | Recommended Download | Requirements | Platform Guide |
| :--- | :--- | :--- | :--- | :--- |
| **Windows x64** | `v2.8.0` | `JingChuang-v2.8.0-Windows-x64-Setup.exe` (Zero-UAC User Setup)<br/>`JingChuang-v2.8.0-Windows-x64-Portable.exe` (Portable Single EXE) | Windows 10/11 x64<br/>.NET Framework 4.8 (built-in) | Below |
| **macOS** | `v1.0.0` | `JingChuang-macOS-v1.0.0-Universal.dmg` (Apple Silicon + Intel) | macOS 14.0+ (No paid Apple cert / No SIP disable) | [macos/README.md](macos/README.md) |
| **Android** | `v1.0.0` | `JingChuang-Android-v1.0.0-release.apk` (`arm64-v8a` / `armeabi-v7a` / `x86_64`) | Android 10–15 (API 29–35, 16 KB page aligned) | [android/README.md](android/README.md) |
| **iOS** | `v1.0.0` | `JingChuang-iOS-v1.0.0-Full-Unsigned.ipa` (Full VPN + Isolated Browser)<br/>`JingChuang-iOS-v1.0.0-Lite-Unsigned.ipa` (VPN-Free Isolated Browser) | iOS 17.0+ (Resign with Developer cert / SideStore / TrollStore) | [ios/README.md](ios/README.md) |

---

## Cross-Platform Capability Matrix

| Anti-Leak & Isolation Feature | Windows `2.8` | macOS `1.0` | Android `1.0` | iOS `1.0` |
| :--- | :--- | :--- | :--- | :--- |
| **Multi-Profile Proxy Routes** (Residential SOCKS5 primary + Generic SOCKS5 / HTTP CONNECT) | ✅ Up to 32 | ✅ Multi-profile | ✅ Multi-profile | ✅ Multi-profile |
| **Physical NIC Binding & Loop Prevention** | `IP_UNICAST_IF` + `GetBestRoute2` | `IP_BOUND_IF` + host route | `VpnService.protect()` + `bindSocket()` | `NEPacketTunnelNetworkSettings` exclusions |
| **Kernel / TUN Anti-Leak Enforcement** | Windows WFP Guard subprocess | `utun` + `hev-socks5-tunnel` + `pf` (`com.apple/000.jingchuang`) | `VpnService` + `hev-socks5-tunnel` 2.21.0 | `NEPacketTunnelProvider` + `Tun2SocksKit` 5.20.0 |
| **Strict Encrypted DNS (Cloudflare DoH `1.1.1.1:443`)** | ✅ `ATYP=1` public IPv4 only | ✅ Virtual `10.8.0.53` + transparent port-53 DoH + DoT 853 block | ✅ Virtual `10.8.0.53` + DoT 853 & direct TCP 53 block | ✅ Virtual `10.8.0.53` + DoT 853 & direct TCP 53 block |
| **Controlled Public STUN UDP** (12 curated STUN hosts + exit parity) | ✅ WFP loopback slots + `UDP ASSOCIATE` | ✅ TUN + `UDP ASSOCIATE` | ✅ TUN + `UDP ASSOCIATE` | ✅ TUN + `UDP ASSOCIATE` |
| **Isolated Browser & Region Locale/Timezone Alignment** | Chrome / Edge ephemeral profile + anonymous CDP pipe | Chrome / Edge anonymous CDP pipe + built-in `WKWebView` | Built-in `ProxyController` Fail-Closed WebView | Built-in `WKWebsiteDataStore.proxyConfigurations` |
| **Per-App Isolation** | Chrome / Edge / Codex / Antigravity / Claude / `curl` / WinSCP / **Custom `.exe`** | Chrome / Edge / AI desktop apps / **Custom `.app`** | **Per-App Split** (Global / Allowlist / Disallowlist) | System VPN + VPN-free browser container |
| **15s Dual-Exit Monitor & Kill Switch** | ✅ Cuts relay + terminates job + revokes WFP | ✅ Blackhole `pf` + state flush + wake re-verify | ✅ Blackhole Kill Switch + Doze wake re-verify | ✅ Blackhole Kill Switch + lock-wake re-verify |
| **Encrypted Credential Storage** | Windows DPAPI (`CurrentUser`) | macOS Keychain | Android Keystore (AES-256-GCM) | iOS Keychain (dynamic shared access group) |

---

## Repository Layout

```text
jingchuang/
├── src/                  # Windows 2.8 pure C# (.NET Framework 4.8) zero-dependency launcher
├── installer/            # Windows native graphical Setup & Uninstaller (Setup.cs)
├── tests/                # Windows offline verification suite (Checks.cs)
├── docs/assets/          # Brand logo and UI screenshots
├── android/              # Android 1.0 native app (Kotlin + Compose + hev-socks5-tunnel 2.21.0)
├── macos/                # macOS 1.0 native app (SwiftUI + AppKit + JingTunnelHelper + pf + Universal hev)
├── ios/                  # iOS 1.0 native app (SwiftUI + NEPacketTunnelProvider + Tun2SocksKit 5.20.0)
└── .github/workflows/    # Dedicated CI pipelines for Windows, Android, macOS, and iOS
```

---

## Build & Test from Source

### Windows (Zero external SDK or NuGet packages)
```powershell
git clone https://github.com/susbcd2007/jingchuang.git
cd jingchuang

# Build portable main executable
powershell -ExecutionPolicy Bypass -File .\src\build.ps1

# Build graphical User Setup installer (dist\净窗-Windows-v2.8.0-安装程序.exe)
powershell -ExecutionPolicy Bypass -File .\installer\build-installer.ps1

# Build & run offline verification suite (no UAC or internet required)
powershell -ExecutionPolicy Bypass -File .\src\build.ps1 -Tests
.\tests\Checks.exe
.\tests\Checks.exe --relay
.\tests\Checks.exe --udp-relay
.\tests\Checks.exe --job
```

### Android (JDK 17 + Android SDK 35)
```bash
cd android
./gradlew :jing-core:test :app:assembleRelease --no-daemon
```

### macOS (Xcode 16+ & XcodeGen)
```bash
cd macos
swift test --package-path Packages/JingCore
./scripts/build-dmg.sh
```
> The macOS download is not notarized by Apple. See the [macOS installation and first-launch guide](macos/README.md#在-mac-上安装与首次打开) (Chinese) and [Apple’s guidance on opening apps safely](https://support.apple.com/en-us/102445).

### iOS (Xcode 16+ & XcodeGen)
```bash
cd ios
swift test --package-path Packages/JingCore
xcodegen generate
```

---

## Security, Contributing & License

- **Security Policy**: Read [SECURITY.md](SECURITY.md) for the cross-platform threat model, boundaries, and private vulnerability disclosure.
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- **License**: Released under the [MIT License](LICENSE).

> **Disclaimer**: Intended strictly for network isolation testing, privacy research, and compliant development workflows. Users are responsible for complying with applicable laws and service terms.
