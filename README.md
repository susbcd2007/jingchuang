<div align="center">

<img src="docs/assets/logo.svg" alt="JingChuang Logo" width="84" height="84" />

# 净窗 · JingChuang

**面向 Windows 的多路线防泄露代理隔离启动器（主推纯住宅 SOCKS5 专线）**

基于 Windows WFP 内核过滤、物理网卡绑定、加密 DoH 解析与受控 STUN UDP 中转，支持多组代理路线（住宅 SOCKS5 专线 / 通用 SOCKS5 / 通用 HTTP CONNECT）与自定义 `.exe` 桌面程序隔离，提供零系统侵入、故障即熔断的隔离网络环境。

**简体中文** · [English](README_EN.md)

[![CI](https://github.com/susbcd2007/jingchuang/actions/workflows/ci.yml/badge.svg)](https://github.com/susbcd2007/jingchuang/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/susbcd2007/jingchuang?color=006B60&label=Release)](https://github.com/susbcd2007/jingchuang/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-162D3A)](https://github.com/susbcd2007/jingchuang/releases/latest)
[![Runtime](https://img.shields.io/badge/.NET%20Framework-4.8-512BD4)](#从源码编译与测试)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-006B60)](#从源码编译与测试)
[![License](https://img.shields.io/github/license/susbcd2007/jingchuang?color=006B60)](LICENSE)

<br />

<img src="docs/assets/screenshot-main.png" alt="净窗主界面预览" width="680" />

</div>

---

## 核心特性

- **纯住宅 IP 物理直连**：检测并锁定本机唯一在线物理网卡（`IP_UNICAST_IF` + 源地址绑定 + `GetBestRoute2` 复核），直接以 RFC 1929 用户名密码认证连接住宅 SOCKS5 网关，不修改系统代理、不依赖任何第三方代理客户端。
- **WFP 内核级防泄露**：启动时通过独立提权守护进程下发 Windows Filtering Platform（WFP）阻止规则，按程序完整路径封堵直连外网 IPv4、全部 IPv6、DNS 53 与非白名单 UDP；会话结束自动撤销全部规则。
- **全链路加密 DNS（DoH）**：受控程序禁止本地解析域名，本地回环中转强制经住宅专线通过 Cloudflare DoH（`1.1.1.1` / `cloudflare-dns.com`）完成 A 记录解析，并仅以 `ATYP=1`（公网 IPv4）向上游发起 `CONNECT`，杜绝本地 DNS 泄露与网关代查域名。
- **受控公网 STUN UDP**：针对浏览器 WebRTC，仅放行专用回环段 `127.18.0.1..N` 上的主流 STUN 端口（`3478` / `19302`），经住宅 SOCKS5 `UDP ASSOCIATE` 转发并实时核验公网 UDP 出口与 TCP 出口一致；非白名单 UDP 全部在内核层静默拦截。
- **出口地区时区与语言对齐**：自动读取出口 IP 对应地区、时区与语言，通过 Chromium 匿名管道（`--remote-debugging-pipe`，不开放调试端口）覆盖主页面、跨进程 iframe 与 Worker 的时区和区域设置。
- **15 秒持续双核验与熔断**：运行期间每 15 秒核对物理网卡、住宅配置摘要、Cloudflare/IP123 出口及公网 UDP 一致性；一旦路由变动、出口漂移或代理中断，立即切断中转、结束受控作业并撤销规则。
- **零依赖单文件 & DPAPI 加密**：纯 C#（.NET Framework 4.8）编写，零第三方 NuGet 包；住宅代理凭据不随代码分发，仅在用户填写后使用当前 Windows 账户 DPAPI 加密保存在本机。

---

## 界面预览

<table>
  <tr>
    <td align="center" width="52%">
      <img src="docs/assets/screenshot-empty.png" alt="首次启动未配置状态" />
      <br />
      <sub><b>首次启动</b>：默认不含任何代理凭据，界面简洁无常驻干扰</sub>
    </td>
    <td align="center" width="48%">
      <img src="docs/assets/screenshot-proxy.png" alt="住宅 SOCKS5 网关配置弹窗" />
      <br />
      <sub><b>住宅代理设置</b>：仅接受标准公网 IPv4，使用本机 Windows DPAPI 加密保存</sub>
    </td>
  </tr>
</table>

---

## 工作原理与隔离架构

```mermaid
flowchart LR
    App["受控应用 (Chrome / Edge / AI 桌面端)"] -->|"127.0.0.1 受限端口 + PID 归属校验"| Relay["净窗本地中转 (HTTP / SOCKS5 / STUN UDP)"]
    App -.->|"直连外网 / IPv6 / DNS 53 / 非白名单 UDP"| WFP["Windows WFP 内核拦截"]
    Relay -->|"RFC 8484 DoH (1.1.1.1)"| NIC["唯一物理网卡绑定 (IP_UNICAST_IF)"]
    Relay -->|"ATYP=1 公网 IPv4 + RFC 1929 认证"| NIC
    NIC -->|"住宅 SOCKS5 专线 (TCP & UDP ASSOCIATE)"| Gateway["住宅代理网关"]
    Gateway --> Internet["目标公网服务"]
    Watch["每 15 秒出口双核验与熔断监控"] -.->|"异常立即断流并撤销 WFP 规则"| Relay
```

---

## 支持的应用与隔离模式

| 应用 | 隔离方式 | 网络放行边界 |
| :--- | :--- | :--- |
| **Google Chrome / Microsoft Edge** | 离线签名校验 + 独立临时副本 + 全新无痕 Profile | 仅放行本地中转单端口（HTTPS 443）与白名单回环 STUN UDP；禁止直连外网、IPv6、DNS 53 |
| **Codex / Antigravity / Claude** | 离线校验主程序及核心子组件签名（原地隔离） | 放行本地中转 TCP 与必需的 `127.0.0.1` 本地 IPC；WFP 封堵全部外网直连、IPv6、UDP、DNS 53 |
| **系统 `curl.exe`** | 独立临时会话执行单次 HTTPS HEAD 检测 | 仅放行本地中转单端口，检测完毕自动销毁临时目录与 WFP 规则 |
| **WinSCP** | 独立临时会话（仅支持 HTTPS WebDAV） | 仅放行本地中转单端口，不继承历史配置 |
| **自定义 `.exe` 程序** | 原地隔离（本地固定盘路径校验 + 自动识别签名与 Electron 架构） | 注入代理/时区环境变量与 WFP 封堵全部外网直连、IPv6、UDP、DNS 53，保留 `127.0.0.1` 本地 IPC |

---

## 快速开始

### 1. 下载运行

1. 前往 [Releases](https://github.com/susbcd2007/jingchuang/releases/latest) 下载最新的 `JingChuang-v*.exe`。
2. 运行前，按该版本发布页的说明核对下载文件的 SHA-256。若与 `SHA256SUMS.txt` 中的值不一致，请勿运行。
3. **普通双击启动**（请勿直接以管理员身份运行；程序仅在写入和撤销 WFP 内核规则时通过独立子进程申请一次 UAC 授权）。
4. 点击右上角 **住宅代理**，填写你自己的住宅 SOCKS5 网关公网 IPv4、端口、账号、密码并点击 **加密保存**。
5. 选择应用卡片并点击启动；你也可以先点击底部 **本机自检** 或 **出口核验** 验证本机 WFP 过滤与实际出口一致性。

### 2. 环境要求

- **操作系统**：Windows 10 / Windows 11（64 位）
- **运行环境**：.NET Framework 4.8（Windows 10 1903+ / Windows 11 默认内置）
- **网络条件**：单一活跃物理网络接口（以太网或 Wi-Fi），以及一个支持用户名密码认证的公网 IPv4 住宅 SOCKS5 网关（如需浏览器受控 STUN UDP，网关需支持 RFC 1928 `UDP ASSOCIATE`）

---

## 从源码编译与测试

本项目无任何外部包依赖，直接使用 Windows 内置的 .NET Framework 4.8 `csc.exe` 即可一键编译：

```powershell
# 克隆仓库
git clone https://github.com/susbcd2007/jingchuang.git
cd jingchuang

# 编译主程序（默认输出至仓库根目录 净窗.exe，也可通过 -OutFile 指定文件名）
powershell -ExecutionPolicy Bypass -File .\src\build.ps1

# 编译一键图形化安装程序（输出至 dist\净窗-Windows-v2.8.0-安装程序.exe，安装全程免 UAC）
powershell -ExecutionPolicy Bypass -File .\installer\build-installer.ps1

# 编译测试程序
powershell -ExecutionPolicy Bypass -File .\src\build.ps1 -Tests

# 运行离线自动化测试套件（无需 UAC，无需外网或真实代理）
.\tests\Checks.exe
.\tests\Checks.exe --relay
.\tests\Checks.exe --udp-relay
.\tests\Checks.exe --job
```

> **提示**：全部代码在 `/warn:4 /warnaserror+` 严格编译模式下构建，提交 PR 前请确保零警告编译并通过全部离线测试。

---

## 安全模型与边界

- **本地凭据存储**：住宅 SOCKS5 配置使用 Windows `ProtectedData`（`DataProtectionScope.CurrentUser`）加密保存在 `%LOCALAPPDATA%\JingChuang-Residential\residential.v1.dpapi`，不写入日志、不回填旧账号密码。
- **不承诺与非目标**：
  - 住宅直连时，上游住宅网关可以看到你本机宽带的公网 IP；普通 SOCKS5 认证本身为明文（RFC 1929），请仅连接你信任的网关。
  - 若桌面应用内部插件主动拉起未被隔离列表覆盖的外部命令行程序，该外部子进程可能不受原应用路径 WFP 规则约束。
  - 更多安全边界与漏洞上报流程请阅读 [SECURITY.md](SECURITY.md)。

---

## 常见问题（FAQ）

<details>
<summary><b>为什么提示“检测到多个可用的物理 IPv4 出口”？</b></summary>

为了防止直连套接字意外走错网卡，净窗要求本机仅保留 **唯一一个** 在线物理网卡（以太网或 Wi-Fi）。如果你同时插着网线并连接了 Wi-Fi，请临时禁用其中一个后再试。

</details>

<details>
<summary><b>为什么启动时会弹出一次 Windows 管理员授权（UAC）？</b></summary>

净窗需要向 Windows Filtering Platform（WFP）写入基于程序路径的临时阻断规则，以在内核层禁止受控进程绕过代理直连外网或泄露 UDP/DNS。UAC 仅授予独立的轻量守护子进程，主界面和受控应用本身始终以普通用户权限运行，退出时自动撤销全部规则。

</details>

<details>
<summary><b>为什么不能以管理员身份直接双击运行？</b></summary>

出于最小权限原则，净窗拒绝主程序直接以高权限运行，防止拉起的浏览器或桌面应用继承管理员权限。请直接普通双击启动。

</details>

<details>
<summary><b>支持域名格式的住宅代理地址吗？</b></summary>

不支持。为了避免在建立住宅隧道前触发系统本地 DNS 解析，住宅网关地址仅接受标准公网 IPv4。

</details>

---

## 参与贡献与许可

- 欢迎提交 Issue 或 Pull Request，详情请参阅 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CHANGELOG.md](CHANGELOG.md)。
- 本项目基于 [MIT License](LICENSE) 开源。

> **免责声明**：本工具仅用于网络隔离测试、隐私保护与合法合规的研发调试场景。使用本工具时请遵守所在国家/地区的法律法规以及目标服务的使用条款，开发者不对任何滥用行为承担责任。
