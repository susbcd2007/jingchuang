<div align="center">

<img src="docs/assets/logo.svg" alt="JingChuang Logo" width="84" height="84" />

# JingChuang · 净窗

**A Residential-SOCKS5-Only Anti-Leak Isolation Launcher for Windows**

Built on Windows Filtering Platform (WFP), physical NIC binding, DNS-over-HTTPS (DoH), and controlled STUN UDP relay — providing a clean, fail-closed isolated network sandbox for browsers and desktop AI clients without altering system proxy settings.

[简体中文](README.md) · **English**

[![CI](https://github.com/susbcd2007/jingchuang/actions/workflows/ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/susbcd2007/jingchuang?color=006B60&label=Release)](https://github.com/susbcd2007/jingchuang/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-162D3A)](https://github.com/susbcd2007/jingchuang/releases/latest)
[![Runtime](https://img.shields.io/badge/.NET%20Framework-4.8-512BD4)](#build--test-from-source)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-006B60)](#build--test-from-source)
[![License](https://img.shields.io/github/license/susbcd2007/jingchuang?color=006B60)](LICENSE)

<br />

<img src="docs/assets/screenshot-main.png" alt="JingChuang Main Window" width="680" />

</div>

---

## Highlights

- **Direct Residential SOCKS5 via Bound Physical NIC**: Detects and pins the single active hardware network adapter (`IP_UNICAST_IF` + local source binding + `GetBestRoute2` verification), connecting straight to your residential SOCKS5 gateway with RFC 1929 username/password authentication. Zero third-party proxy clients required; system proxy settings remain untouched.
- **Kernel-Level WFP Anti-Leak Rules**: Uses a dedicated elevated guard subprocess to install per-executable Windows Filtering Platform (WFP) block filters denying direct outbound IPv4, all IPv6, DNS port 53, and unauthorized UDP. Every rule is removed automatically when sessions stop.
- **Strict DNS-over-HTTPS (DoH)**: Local DNS resolution is blocked for managed apps. The local loopback relay resolves domains through Cloudflare DoH (`1.1.1.1` / `cloudflare-dns.com`) exclusively over the residential tunnel and forwards only `ATYP=1` public IPv4 `CONNECT` requests upstream.
- **Controlled Public STUN UDP**: For browser WebRTC, permits UDP only to curated STUN loopback slots (`127.18.0.1..N` on ports `3478` / `19302`), relayed over residential SOCKS5 `UDP ASSOCIATE` with continuous public UDP/TCP exit parity verification.
- **Automatic Timezone & Locale Alignment**: Matches isolated browser timezone and language to the verified exit region over Chromium's anonymous `--remote-debugging-pipe` (no open debugging port), covering pages, cross-origin iframes, and Workers.
- **15-Second Continuous Verification & Kill Switch**: Periodically checks the physical adapter, encrypted config digest, Cloudflare/IP123 exit IP, and UDP exit parity. Any drift, disconnect, or anomaly immediately terminates the relay, closes managed jobs, and revokes WFP rules.
- **Zero-Dependency Single Executable & DPAPI Storage**: Pure C# (.NET Framework 4.8) compiled with built-in `csc.exe` and zero NuGet packages. No proxy credentials are shipped; user settings are stored locally with Windows DPAPI (`DataProtectionScope.CurrentUser`).

---

## Architecture

```mermaid
flowchart LR
    App["Managed App (Chrome / Edge / AI Desktop)"] -->|"127.0.0.1 Restricted Port + PID Check"| Relay["JingChuang Local Relay (HTTP / SOCKS5 / STUN UDP)"]
    App -.->|"Direct WAN / IPv6 / DNS 53 / Other UDP"| WFP["Windows WFP Kernel Block"]
    Relay -->|"RFC 8484 DoH (1.1.1.1)"| NIC["Bound Physical NIC (IP_UNICAST_IF)"]
    Relay -->|"ATYP=1 Public IPv4 + RFC 1929 Auth"| NIC
    NIC -->|"Residential SOCKS5 (TCP & UDP ASSOCIATE)"| Gateway["Residential Gateway"]
    Gateway --> Internet["Target Public Services"]
    Watch["15s Dual-Exit Monitor & Kill Switch"] -.->|"Fail-Closed Cut & Cleanup"| Relay
```

---

## Quick Start

1. Download the latest `JingChuang-v*.exe` from [Releases](https://github.com/susbcd2007/jingchuang/releases/latest).
2. Before running the executable, follow the release page instructions to compare its SHA-256 with the value in `SHA256SUMS.txt`. If the values differ, do not run it.
3. Double-click as a **standard user** (do not launch directly as Administrator; UAC is requested only for the WFP guard helper when applying filters).
4. Click **住宅代理** (Residential Proxy) in the top right, enter your public IPv4 residential SOCKS5 gateway, port, username, and password, then save.
5. Pick an app card and launch, or click **本机自检** (Local Self-Test) / **出口核验** (Exit Audit) to validate WFP enforcement and exit consistency.

---

## Build & Test from Source

Requires Windows x64 with .NET Framework 4.8 (pre-installed on Windows 10/11). No Visual Studio or external SDK is required:

```powershell
git clone https://github.com/susbcd2007/jingchuang.git
cd jingchuang

# Build main executable
powershell -ExecutionPolicy Bypass -File .\src\build.ps1

# Build & run offline verification suite (no UAC or internet required)
powershell -ExecutionPolicy Bypass -File .\src\build.ps1 -Tests
.\tests\Checks.exe
.\tests\Checks.exe --relay
.\tests\Checks.exe --udp-relay
.\tests\Checks.exe --job
```

---

## Security, Contributing & License

- **Security Policy**: See [SECURITY.md](SECURITY.md) for the threat model, boundaries, and vulnerability disclosure process.
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- **License**: Released under the [MIT License](LICENSE).

> **Disclaimer**: Intended strictly for network isolation testing, privacy research, and compliant development workflows. Users are responsible for complying with applicable laws and service terms.
