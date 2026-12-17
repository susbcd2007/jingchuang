# 净窗 iOS 1.0

面向 **iOS 17.0+** 的原生防泄露住宅专线隧道与无痕隔离浏览器二合一应用，完整延续 Windows 桌面版「净窗 2.7」的核心防泄露安全理念。

---

## 核心特性与架构

### 1. 二合一防泄露形态
- **全机防泄露 VPN 隧道（`JingPacketTunnel` / `NEPacketTunnelProvider`）**：
  - 保护手机上的 Claude、ChatGPT、Safari 等全部原生 App；
  - 基于低内存 `Tun2SocksKit`（`hev-socks5-tunnel`，内存控制在 10–18 MB，远离 iOS 50 MB 扩展红线）对接纯 Swift `JingCore.LocalRelayServer`；
  - 通过 `NEPacketTunnelNetworkSettings` 精确排除上游代理网关（及 STUN 中继 IP）防止路由自环，捕获全部 IPv6（统一在本地中转拒收 `ATYP=4`）并重定向系统 DNS 至虚拟地址 `10.8.0.53`；
  - 强制所有 DNS A 记录经所选代理以 **Cloudflare DoH (`1.1.1.1:443`)** 解析，对 AAAA / HTTPS / SVCB 返回干净空应答消除 IPv6 与 QUIC 提示；
  - 严格阻断 QUIC（UDP 443）与非白名单 UDP；住宅 SOCKS5 专线支持按需开启 **12 个主流 STUN 服务器受控公网 UDP（RFC 1928 `UDP ASSOCIATE` + RFC 5389 实时公网 IP 核验）**；
  - **严格黑洞熔断（Kill Switch）**：启动前核对 `ip123.in` + Cloudflare Trace（+ STUN 公网 UDP）三方完全一致，运行中每 15 秒基于单调时钟与系统时钟双时钟复检。发生出口漂移、UDP 不一致或网关断联时，保持 VPN 占位但立即切断所有转发并推送通知，**绝不回退蜂窝或 Wi-Fi 真实网络**。
- **免 VPN 内置隔离浏览器（iOS 17+ `WKWebsiteDataStore.proxyConfigurations`）**：
  - 每次启动均创建全新 `WKWebsiteDataStore.nonPersistent()` 无痕容器（关闭即彻底销毁 Cookie / 缓存 / LocalStorage）；
  - 通过 iOS 17 原生代理配置独占绑定至 App 进程内 `LocalRelayServer`（严格 HTTPS 443 + Cloudflare DoH + 15 秒出口漂移熔断）；
  - 无需开启系统 VPN 即可独立使用（可与 Shadowrocket / Stash 等其他 VPN 和平共存）；
  - 页面最早期自动注入出口地区的时区（`Intl.DateTimeFormat` + `Date.getTimezoneOffset`）与首选语言，并支持严格模式屏蔽 `RTCPeerConnection` 与一键 WebRTC 测漏。

### 2. 多组代理路线与硬件加密存储
- 主推 **住宅 SOCKS5 专线**：强制标准公网 IPv4、强制 RFC 1929 用户名密码认证（绝不接受降级为无认证），支持多套住宅节点一键切换；
- 兼容 **通用 SOCKS5** 与 **通用 HTTP CONNECT** 代理；
- 全部敏感凭据通过 iOS **Keychain** 硬件加密保存，绝不明文落盘 JSON；支持 `keychain-access-groups` 与苹果官方 `NETunnelProviderProtocol.passwordReference` 双重安全交接（即使第三方签名工具修改了权限配置仍可安全交付密码）；
- 复刻桌面版防误发规则：更换代理地址、端口或用户名时强制要求重新输入密码。

---

## 与 Windows 桌面版净窗 2.7 对照

| 安全能力 | Windows 净窗 2.7 | 净窗 iOS 1.0 |
| --- | --- | --- |
| 住宅 SOCKS5（RFC 1929 防降级 + ATYP=1） | 支持 | **1:1 完整复刻**（支持多组路线管理） |
| 加密 DNS（Cloudflare `1.1.1.1:443` DoH） | 支持 | **1:1 完整复刻**（全机虚拟 DNS `10.8.0.53` + 浏览器中转统一强制） |
| 出口三方基线 + 15 秒巡检 + 时区校正 | 支持 | **1:1 完整复刻**（含 Virginia → New_York 与多语言城市规则） |
| 异常断流保护 | 撤销中转 + 终止受控进程 | **严格黑洞熔断（Kill Switch）** + 系统通知 |
| 受控公网 STUN UDP（12 个白名单） | WFP + 回环中转 | TUN SOCKS5 UDP 拦截 + RFC 1928 `UDP ASSOCIATE` 实时核验 |
| 隔离浏览器 | Chrome 临时无痕副本 + CDP | `WKWebsiteDataStore.nonPersistent()` + `proxyConfigurations` + `WKUserScript` |
| 凭据加密 | Windows DPAPI | iOS Keychain（+ `passwordReference` 跨进程安全交接） |

---

## 目录结构

```text
净窗iOS/
├── project.yml                      # XcodeGen 工程配置（Full 二合一版 + Lite 免 VPN 变体）
├── .github/workflows/ios-build.yml  # macOS-latest 自动跑单元测试并构建 .ipa
├── Packages/JingCore/               # 纯 Swift 核心引擎（iOS 17+ / macOS 14+，含 7 组 XCTest）
├── JingChuangApp/                   # iOS 17 SwiftUI 主应用与免 VPN 隔离浏览器
├── JingPacketTunnel/                # NEPacketTunnelProvider 系统级 VPN 隧道扩展
└── scripts/
    ├── generate-icon.ps1            # 品牌图标生成脚本
    └── verify-project.ps1           # Windows 本地静态与配置完整性核验脚本
```

---

## Windows 无 Mac 构建与安装到 iPhone（保姆级步骤）

### 第一步：推送到 GitHub 自动云构建 `.ipa`
1. 在 GitHub 新建一个**私有仓库**（推荐 Private）。
2. 在本目录打开 PowerShell 执行：
   ```powershell
   git init
   git add .
   git commit -m "feat: 初始化净窗 iOS 1.0"
   git branch -M main
   git remote add origin https://github.com/<你的用户名>/<仓库名>.git
   git push -u origin main
   ```
3. 打开 GitHub 仓库的 **Actions → Build JingChuang iOS**：
   - 工作流会自动在 `macos-latest` 上先运行 `swift test` 验证 `JingCore` 全部单元测试；
   - 随后自动编译并产出两个未签名可重签安装包（在页面底部 **Artifacts → `JingChuang-iOS-Unsigned-IPAs`** 下载）：
     - **`JingChuang-Full-Unsigned.ipa`**：完整二合一版（含全机 VPN 隧道扩展 + 隔离浏览器）；
     - **`JingChuang-Lite-Unsigned.ipa`**：轻量免 VPN 版（不含扩展，免费 Apple ID 也可直接自签体验隔离浏览器）。
   - 如需提前对齐你自己的证书 Bundle ID，可点击右上角 **Run workflow**，直接填写 `bundle_id_main`（例如 `com.yourname.jingchuang`）与 `app_group_id` 后运行。

### 第二步：使用付费证书 / 全能签 / 轻松签安装到 iPhone（iOS 17.0+）
1. **关键前提（决定 VPN 隧道能否启动）**：
   - 安装 `JingChuang-Full-Unsigned.ipa` 时，你的付费个人证书 / 开发者证书对应的描述文件必须包含：
     - **Network Extensions**（`packet-tunnel-provider`，`NETunnelProviderManager` 无需额外的 Personal VPN `allow-vpn` 权限）
     - **App Groups**（建议与主包对应，如 `group.<主包 Bundle ID>`）
   - 在轻松签 / 全能签中签名时，勾选「同时签名插件（`JingPacketTunnel.appex`）」，确保主应用为 `<你的包名>`，隧道插件为 `<你的包名>.tunnel`。
2. 安装后首次打开「净窗」：
   - 进入 **代理路线** → 点击右上角 **+** 添加你的住宅 SOCKS5 专线（公网 IPv4、端口、用户名、密码）；
   - 返回 **控制中心** → 点击 **本机自检** 核验 Keychain 与 App Group 权限；
   - 点击 **出口核验** 实测 IP123 + Cloudflare + DoH + STUN 公网 UDP 一致性；
   - 点击 **核验出口并开启全机隧道**（首次会弹出系统 VPN 授权框，点允许并验证面容 ID），或直接切到 **隔离浏览器** 免 VPN 打开无痕网页！

### 可选：配置 GitHub Secrets 全自动产出已签名 `.ipa`
如果你拥有 Apple 付费开发者账号的 P12 证书以及主应用 + 隧道扩展两份 `.mobileprovision` 描述文件，可在仓库 **Settings → Secrets and variables → Actions** 中添加：
- `IOS_P12_BASE64`（P12 文件的 Base64）
- `IOS_P12_PASSWORD`（P12 导入密码）
- `IOS_MAIN_PROVISION_BASE64`（主应用描述文件的 Base64）
- `IOS_TUNNEL_PROVISION_BASE64`（`JingPacketTunnel` 扩展描述文件的 Base64）
- `IOS_TEAM_ID`（10 位 Apple Team ID）
- `IOS_EXPORT_METHOD`（如 `ad-hoc` 或 `development`）

在 Actions 手动触发 **Run workflow** 并勾选 `sign_with_secrets` 即可直接下载已签名的 `JingChuang-Full-Signed.ipa`。

---

## 本机 Windows 静态校验

在 Windows PowerShell 下可随时执行本地核验脚本，检查所有 Swift 源码配对括号、凭据零泄露、纯 ASCII 隧道配置、资源清单与图标尺寸：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-project.ps1
```
