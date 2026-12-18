# 净窗 macOS 1.0 · JingChuang for macOS

面向 **macOS 14.0+（Apple Silicon M1–M4 + Intel Universal）** 的原生三合一防泄露住宅专线桌面应用：**全机 `utun + pf` 零泄露隧道**、**桌面应用隔离启动器（含 Chrome / Edge 匿名管道 CDP 时区语言对齐）** 与 **免提权内置无痕隔离浏览器**，完整延续 Windows 2.7、iOS 1.0 与 Android 1.0 的核心零泄露安全理念。

---

## 核心特性与架构

### 1. 三合一防泄露形态（免付费 Apple 开发者证书、免关 SIP）
- **全机防泄露隧道（`utun` + `hev-socks5-tunnel` + `pf` 锚点）**：
  - 无需 \$99/年 Apple 付费开发者账号、无需关闭 SIP，也**不在 `/Library/LaunchDaemons` 留下任何后台常驻服务**；
  - 开启时按需弹一次 macOS 原生管理员认证（支持触控 ID / 密码），拉起内嵌特权助手 `jing-tunnel-helper` 与同源 `hev-socks5-tunnel` 2.21.0 低内存协议栈；
  - 自动锁定物理网口（`IP_BOUND_IF` + 主机直连路由防自环），将系统 DNS 内存态（`SCDynamicStore`，不污染磁盘配置）重定向至 `10.8.0.53` 并强制经代理走 **Cloudflare DoH（`1.1.1.1:443`）**；
  - 挂载独立 `pf` 锚点 `com.apple/000.jingchuang`：放行回环与 `utun` IPv4，物理网口仅放行 DHCP 与上游代理网关（及可选 STUN 中继），**内核层彻底阻断全部 IPv6、直连 DNS 53 与一切旁路 IPv4**；
  - **15 秒双时钟巡检 + 休眠唤醒复核 + 切网黑洞熔断（Kill Switch）**：发生出口漂移、UDP 不一致或物理网卡切换时，立即切断中转并将 `pf` 切换为全黑洞模式，绝不回退本机真实网络；关闭隧道或退出应用即自动撤销全部规则与路由。
- **桌面应用隔离启动器（免管理员密码，可叠加全机隧道）**：
  - 自动探测并支持一键隔离启动 **Google Chrome、Microsoft Edge、Claude、Codex、Antigravity、ChatGPT Desktop、系统 `curl`**，以及通过文件选择器添加**任意自定义 `.app`**；
  - Chrome / Edge 支持独立临时无痕 `--user-data-dir`、`--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`、禁 QUIC 与非代理 WebRTC UDP、离线 `codesign` 校验，并 1:1 复刻 Windows 桌面版 **POSIX 匿名管道（`--remote-debugging-pipe`，fd 3/4，不开放任何调试端口）CDP 实时对齐主页面、跨进程 iframe 与 Worker 的时区和首选语言**；
  - 开启「全机防泄露隧道」后再启动 Chrome / Edge，将自动进入 **“内核级零泄露 + 无痕临时 Profile + CDP 时区语言对齐”** 叠加模式。
- **免提权内置无痕隔离浏览器（macOS 14+ `WKWebsiteDataStore.proxyConfigurations`）**：
  - 无需管理员密码、无需接管全机流量；每次启动创建全新 `WKWebsiteDataStore.nonPersistent()` 无痕存储（销毁即清空全部 Cookie / 缓存 / LocalStorage）；
  - 独占绑定进程内严格 HTTPS 443 回环中转与 Cloudflare DoH，页面最早期自动注入出口地区时区（含 Virginia → `America/New_York` 按州校正）与首选语言，默认禁用 `RTCPeerConnection` 并支持一键 WebRTC 测漏。

### 2. 多组代理路线、物理网卡锁定与菜单栏常驻
- 主推 **纯住宅 SOCKS5 专线**（强制标准公网 IPv4、强制 RFC 1929 认证绝不降级、支持 12 节点受控公网 STUN UDP），同时兼容 **通用 SOCKS5** 与 **通用 HTTP CONNECT** 多路线一键切换；
- 全部敏感凭据通过原生 **macOS Keychain** 加密存储，延续“更换网关地址、端口、协议或账号时强制重输密码”防误发规则；
- 智能过滤 `lo0`、`utun*`、`awdl0`、`llw0`、`bridge*`、`anpi*` 等虚拟接口，默认锁定主路由物理网口并在切网时立即熔断，同时在设置中提供对标 Windows 2.7 的 **「严格单物理网卡模式」** 开关；
- 内置原生 **macOS 顶部菜单栏（Menu Bar）** 状态图标：实时查看出口 IP/地区、一键开关隧道、快启隔离 Chrome 或触发紧急黑洞熔断。

---

## 全平台能力对照（Windows / iOS / Android / macOS）

| 安全能力 | Windows 净窗 2.7 | 净窗 iOS 1.0 | 净窗 Android 1.0 | 净窗 macOS 1.0 |
| :--- | :--- | :--- | :--- | :--- |
| 住宅 SOCKS5（RFC 1929 防降级 + `ATYP=1`） | 支持 | 支持（多路线） | 支持（多路线） | **1:1 完整复刻（多路线）** |
| 加密 DNS（Cloudflare `1.1.1.1:443` DoH） | 支持 | 支持（`10.8.0.53`） | 支持（`10.8.0.53`） | **1:1 完整复刻（`SCDynamicStore` + `10.8.0.53`）** |
| 物理网卡绑定与切网熔断 | `IP_UNICAST_IF`（严禁多网卡） | 系统 VPN 排除路由 | `protect()` + 切网监听 | **`IP_BOUND_IF` 锁定主网口（可选严格单网卡）+ 切网黑洞熔断** |
| 内核级防泄露拦截 | Windows WFP | `NEPacketTunnelProvider` | `VpnService` + TUN | **免付费证书 `utun` + `hev-socks5-tunnel` + `pf` 锚点** |
| 外部桌面应用隔离与 CDP 时区对齐 | Chrome/Edge/AI 客户端 | 不适用 | 按 App 分流 | **Chrome/Edge（fd 3/4 匿名管道 CDP）+ AI 客户端 + 自定义 `.app`** |
| 免提权内置隔离浏览器 | 不适用 | `WKWebView` | `ProxyController` | **原生 `WKWebsiteDataStore.proxyConfigurations`** |
| 凭据加密存储 | Windows DPAPI | iOS Keychain | Android Keystore | **macOS Keychain** |

---

## 目录结构

```text
净窗macOS/
├── project.yml                           # XcodeGen 工程配置（JingChuangMac.app + JingTunnelHelper CLI）
├── .github/workflows/macos-build.yml     # macos-latest 自动单测 + Universal hev 编译 + Universal .dmg 出包
├── Packages/JingCore/                    # 纯 Swift 核心引擎（macOS 14+，含 10 组 XCTest）
├── JingTunnelHelper/                     # 按需临时提权 CLI 助手（utun / 路由 / SCDynamicStore DNS / pf 锚点）
├── JingChuangMac/                        # macOS 14+ 原生 SwiftUI + AppKit 主应用与菜单栏常驻界面
├── scripts/
│   ├── build-hev.sh                      # 源码编译官方 hev-socks5-tunnel（Universal arm64 + x86_64）
│   ├── build-dmg.sh                      # M 系列 Mac 真机与 CI 一键单测、编译并打包 .dmg
│   ├── generate-icon.ps1                 # 生成全套 10 种 macOS HIG 标准尺寸图标
│   └── verify-project.ps1                # Windows 本地静态完整性、词法括号与安全配置校验脚本
├── README.md
├── SECURITY.md
└── LICENSE
```

---

## 在 M 系列 Mac 真机上直接编译与打包 `.dmg`

### 1. 环境准备（仅需一次）
- 安装 Xcode 15+（或 Xcode 16+）与命令行工具：`xcode-select --install`
- 安装 XcodeGen：`brew install xcodegen`

### 2. 一键运行全部单测并生成安装包
```bash
cd 净窗macOS
chmod +x scripts/build-hev.sh scripts/build-dmg.sh

# 打包 Apple Silicon + Intel 通用 Universal .dmg（推荐，约 1–2 分钟）
./scripts/build-dmg.sh

# 如只需极速编译当前 M 系列本机 arm64 版本用于自测：
./scripts/build-dmg.sh --native-only
```
构建完成后，在 `dist/` 目录即可看到 `JingChuang-macOS-v1.0.0-Universal.dmg`（及 `.sha256` 校验文件），双击将 `JingChuang.app` 拖入 `Applications` 即可使用。

---

## 通过 GitHub Actions 云构建开源 `.dmg`

1. 在 GitHub 新建仓库并将 `净窗macOS` 目录推送至 `main` 分支：
   ```powershell
   git init
   git add .
   git commit -m "feat: 初始化净窗 macOS 1.0"
   git branch -M main
   git remote add origin https://github.com/<你的用户名>/<仓库名>.git
   git push -u origin main
   ```
2. 打开仓库 **Actions → Build JingChuang macOS**：
   - 自动在 `macos-latest` 上运行 `swift test --package-path Packages/JingCore` 全部 10 组单元测试；
   - 自动编译 Universal `hev-socks5-tunnel` 并打包 `JingChuang-macOS-v1.0.0-Universal.dmg`；
   - 在页面底部 **Artifacts → `JingChuang-macOS-Universal-DMG`** 下载即可。

### 在 Mac 上安装与首次打开

1. 从 [GitHub Releases](https://github.com/susbcd2007/jingchuang/releases) 下载 macOS 的 Universal `.dmg`，按发布页说明核对 SHA-256；如不匹配，请勿运行。
2. 打开 `.dmg`，将 `JingChuang.app` 拖到「应用程序」。
3. 此下载包未经过 Apple 公证，首次打开时 macOS 可能会阻止运行。macOS 15 起，右键或按住 Control 键点按「打开」不再能绕过这个提示。请先阅读 [Apple 的安全打开指南](https://support.apple.com/zh-cn/102445)，仅在确认来源可信且文件未遭篡改时，再按 Apple 的指引决定是否打开。若系统提示 App 已损坏或含有恶意内容，请勿继续。

### 可选：配置 Developer ID 签名与 Apple 公证
如果你拥有付费 Apple Developer ID Application 证书，可在仓库 **Settings → Secrets and variables → Actions** 中配置以下 5 项，然后在 Actions 手动触发并勾选 `sign_and_notarize`：
- `MACOS_CERT_P12_BASE64`
- `MACOS_CERT_PASSWORD`
- `MACOS_NOTARY_APPLE_ID`
- `MACOS_NOTARY_TEAM_ID`
- `MACOS_NOTARY_PASSWORD`

---

## 应急网络恢复

全机隧道关闭或应用退出时会自动清空 `pf` 锚点并还原系统 DNS（且 DNS 仅修改内存态 `SCDynamicStore`，重启即可自动恢复）。如遇到极端断电或异常中断，可在控制中心点击 **修复系统网络与 DNS**，或在终端执行：

```bash
sudo "/Applications/JingChuang.app/Contents/Helpers/jing-tunnel-helper" --recover
```

---

## Windows 本机静态校验

在 Windows 端修改源码后，可随时运行静态与安全核验脚本：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-project.ps1
```

---

> **免责声明**：本工具仅用于网络隔离测试、隐私保护与合法合规的研发调试场景，请遵守当地法律法规与目标服务条款。本项目基于 [MIT License](LICENSE) 开源。
