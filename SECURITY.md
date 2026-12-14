# 安全政策 · Security Policy

## 支持的版本

| 版本 | 安全更新支持 |
| :--- | :--- |
| `2.7.x` | ✅ 支持 |
| `< 2.7` | ❌ 不再维护 |

## 安全目标与边界

净窗（JingChuang）的核心安全目标是防止受控应用在隔离会话期间绕过住宅 SOCKS5 专线发生直连外网、IPv6、DNS 或 WebRTC UDP 泄露：

- **内核层拦截（WFP）**：使用独立提权守护进程下发按可执行路径匹配的阻断过滤规则，会话结束自动撤销。
- **最小权限运行**：主界面、中转服务与受控应用均以普通用户权限运行，拒绝以管理员身份直接启动主程序。
- **凭据本机隔离**：住宅 SOCKS5 凭据通过 Windows DPAPI（`DataProtectionScope.CurrentUser`）加密存储在 `%LOCALAPPDATA%\JingChuang-Residential\residential.v1.dpapi`，不随源码或发行包分发。
- **已知边界**：
  1. 住宅直连时，上游住宅 SOCKS5 网关可观测到你的宽带公网 IP；普通 SOCKS5 RFC 1929 认证本身为明文传输，请勿连接不可信的公网代理。
  2. 桌面应用若通过扩展或脚本拉起不在受控路径列表内的外部二进制程序，该外部程序可能不受 WFP 规则约束。

## 报告安全漏洞

如果你发现了潜在的泄露绕过、WFP 规则缺陷、提权风险或凭据保护问题，请**不要**直接在公开 Issue 中披露利用细节。

请通过以下方式私下反馈：

- 使用 GitHub 仓库的 **Security → Report a vulnerability**（Private Vulnerability Reporting）提交报告；
- 报告中请尽量提供：Windows 版本、复现步骤、预期行为与实际观察结果（请务必先脱敏个人公网 IP 与账号密码）。

我们将在确认漏洞后尽快评估、修复并发布新版本。
