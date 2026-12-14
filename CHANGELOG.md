# 更新日志 · Changelog

本项目版本号遵循 [Semantic Versioning](https://semver.org/) 规范。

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
