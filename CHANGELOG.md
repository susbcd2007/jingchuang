# 更新日志 · Changelog

本项目版本号遵循 [Semantic Versioning](https://semver.org/) 规范。

## [2.8.0] - 2026-12-17

### 全平台开源（Windows 2.8 + macOS 1.0 + Android 1.0 + iOS 1.0）与原生安装包

#### 跨平台开源新增
- **macOS 原生版 `v1.0.0`（`macos/`）**：面向 macOS 14.0+（Apple Silicon + Intel Universal），免付费 Apple 证书、免关 SIP、零常驻 LaunchDaemon；提供 `utun + pf`（`com.apple/000.jingchuang`）全机防泄露隧道、Chrome/Edge 匿名管道 CDP 时区语言对齐、自定义 `.app` 启动器与免提权内置隔离浏览器。
- **Android 原生版 `v1.0.0`（`android/`）**：面向 Android 10–15（满足 16 KB 页对齐），提供系统级 `VpnService + hev-socks5-tunnel` 2.21.0 防泄露隧道（含每会话随机本机认证、阻断 DoT 853/TCP 53 与 Doze 唤醒复检）、按 App 精准分流（全机 / 白名单 / 黑名单）、Fail-Closed 内置隔离浏览器与 Keystore AES-256-GCM 硬件加密。
- **iOS 原生版 `v1.0.0`（`ios/`）**：面向 iOS 17.0+，提供 `NEPacketTunnelProvider` 全机隧道（`Tun2SocksKit` 5.20.0 + 非阻塞事件驱动中转 + 动态 Keychain 共享组）与免 VPN `WKWebsiteDataStore.proxyConfigurations` 隔离浏览器，同时产出 Full 与 Lite 双变体可重签 `.ipa`。
- **四端独立自动化 CI**：新增 `android-ci.yml`、`macos-ci.yml`、`ios-ci.yml`，与 Windows `ci.yml` 共同覆盖四端单元测试与打包验证。

#### Windows 新增功能与关键修复
- **多组代理路线管理（DPAPI 加密）**：升级支持最多 32 条代理路线统一加密保存（`profiles.v2.dpapi`，自动无缝兼容旧版 `residential.v1.dpapi`），主推「住宅 SOCKS5 专线」，并兼容「通用 SOCKS5」与「通用 HTTP CONNECT」一键切换，保持“修改协议/网关/端口/账号不自动沿用旧密码”防误发规则。
- **自定义 `.exe` 程序 WFP 隔离**：在「其他软件…」支持添加并记忆本地任意非系统目录 `.exe` 程序，自动识别签名与 Electron/Chromium 架构，统一施加 WFP 阻断外网直连/IPv6/UDP/DNS 53 与代理/时区环境变量隔离。
- **零依赖 Windows 图形化安装程序**：新增 `installer/Setup.cs` 与 `installer/build-installer.ps1`，产出单文件 `净窗-Windows-v2.8.0-安装程序.exe`，默认安装至 `%LOCALAPPDATA%\Programs\JingChuang`（安装全程免 UAC），支持桌面/开始菜单快捷方式、Windows「应用和功能」卸载注册、覆盖升级及安全降权启动。

#### 关键修复
- **修复 WFP 提权守护进程自检路径校验不一致（P0）**：修正 `Firewall.cs` 中 `IsProbeInsideSessions` 仍核对旧目录名 `JingChuang` 导致 `JingChuang-Residential` 会话目录探针被拒的问题。
- **优化旧版 Windows 10 TLS 1.3 回退**：`Zone.cs` 在系统不支持 TLS 1.3 枚举时即时降级至 TLS 1.2 重试。
- **修正 WFP 撤销事务异常处理**：避免事务提交后若校验异常重复调用 `FwpmTransactionAbort0`。
- **补齐自动化测试覆盖**：新增守护探针校验、多路线 DPAPI 往返、通用 SOCKS5 / HTTP CONNECT 回环联调、自定义程序校验及图形化安装程序端到端静默安装/卸载测试。

## [2.7.0] - 2026-12-14

### 首个开源版本（纯住宅专线版）

#### 新增与核心能力
- **纯住宅 SOCKS5 专线直连**：绑定唯一在线物理网卡（`IP_UNICAST_IF` + `GetBestRoute2`），以 RFC 1929 用户名密码认证直连住宅网关。
- **WFP 内核防泄露隔离**：按可执行文件完整路径下发 Windows Filtering Platform 阻断规则，支持 Chrome / Edge、Codex、Antigravity、Claude、系统 `curl.exe` 与 WinSCP。
- **全链路 Cloudflare DoH**：受控应用所有域名统一经住宅专线加密解析，仅向网关发送公网 IPv4（`ATYP=1`）。
- **受控 STUN UDP 中转**：浏览器模式下仅放行专用回环段白名单 STUN 流量并持续校验公网 UDP 与 TCP 出口一致。
- **出口区域与时区对齐**：通过 Chromium 匿名管道（`--remote-debugging-pipe`）自动匹配出口地区时区与首选语言。
- **持续核验与熔断保护**：每 15 秒复查网卡、配置、Cloudflare/IP123 出口与 UDP 一致性，异常即刻切断中转并清理规则。
- **本机 DPAPI 凭据加密**：无任何预置凭据，用户输入后独立加密保存于 `%LOCALAPPDATA%\JingChuang-Residential\residential.v1.dpapi`。
- **极简界面交互**：移除冗余常驻状态栏与说明弹窗，仅在启动失败时弹窗提示具体原因；内置“本机自检”与“出口核验”弹窗反馈。
- **工程与开源规范**：标准 `src/`、`tests/`、`docs/` 目录结构，配备 MIT 协议、中英双语 README、安全政策、贡献指南及 GitHub Actions Windows 自动编译测试工作流。
