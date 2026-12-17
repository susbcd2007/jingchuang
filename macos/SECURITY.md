# 安全模型与边界 · Security Policy

本文档说明 **净窗 macOS 1.0** 的安全假设、权限隔离设计、防泄露边界以及已知非目标，便于用户准确评估使用风险。

---

## 1. 权限最小化与凭据隔离

- **非特权主进程保管凭据**：全部上游代理账号密码仅保存在当前 macOS 用户的登录钥匙串（`Keychain`，服务标识 `com.jingchuang.macos.credentials`），绝不写入普通 JSON 配置文件或日志；特权助手 `jing-tunnel-helper` **完全不接触**你的代理账号和密码。
- **按需临时提权、零后台常驻**：开启「全机防泄露隧道」时仅通过 macOS 原生管理员授权弹窗临时启动 `jing-tunnel-helper`；关闭隧道、退出应用或主应用异常崩溃时，父进程看门狗会自动撤销 `pf` 锚点、移除分流路由、还原 `SCDynamicStore` 内存态 DNS 并退出，不在 `/Library/LaunchDaemons` 残留任何 root 后台服务。
- **控制通道三重校验**：主应用与特权助手通过 `/tmp/jingchuang-ctrl-*.sock`（权限 `0600`，属主锁定为当前桌面用户 UID/GID）通信，且每条控制指令均同时校验内核 `LOCAL_PEERPID == parentPID` 与每轮随机生成的 48 位十六进制令牌。

---

## 2. 三合一模式的防泄露边界对比

| 工作模式 | 管理员权限 | DNS 防泄露 | IPv6 / QUIC / UDP 拦截 | 核心防泄露边界说明 |
| :--- | :--- | :--- | :--- | :--- |
| **全机防泄露隧道（`utun` + `pf`）** | 开启时弹一次 | 系统 DNS 内存态重定向至 `10.8.0.53` → Cloudflare DoH | `pf` 锚点内核层封堵全部 IPv6、外部 53 与非网关 IPv4；中转层丢弃 QUIC 与非白名单 UDP | **最高强度**：覆盖整台 Mac 全部进程，切网或出口漂移立即切入 `pf` 黑洞，绝不回退本机宽带。 |
| **桌面应用隔离启动器（独立模式）** | 无需 | Chrome/Edge 强制 `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"` | 禁用 QUIC 与非代理 WebRTC UDP；15 秒出口漂移立即终止进程 | **应用层强约束**：若目标外部软件内部主动拉起不遵从代理参数与环境变量的未知子进程，无内核兜底；如需绝对零泄露请先开启「全机防泄露隧道」并叠加启动。 |
| **内置无痕隔离浏览器（`WKWebView`）** | 无需 | 独占绑定本机回环中转 → Cloudflare DoH | 严格仅放行 HTTPS 443，页面早期脚本禁用 `RTCPeerConnection` | **免提权高隔离**：每次会话创建全新 `WKWebsiteDataStore.nonPersistent()`，销毁即清空全部 Cookie / 缓存。 |

---

## 3. 物理网卡绑定与网络还原

- 出站拨号通过 `NWParameters.requiredInterface`（内核 `IP_BOUND_IF`）强绑定至锁定物理网口（自动剔除 `lo0`、`utun*`、`awdl0`、`llw0`、`bridge*`、`anpi*`、`vmenet*` 等虚拟接口），并配合主机直连路由彻底防止 `utun` 自环。
- 系统 DNS 覆盖仅写入 `SCDynamicStore` 内存动态状态，不篡改磁盘上的 `preferences.plist`；即便遭遇意外断电重启，重启后系统网络仍保持干净状态。平时亦可在控制中心点击「修复系统网络与 DNS」一键执行 `jing-tunnel-helper --recover`。

---

## 4. 不承诺与非目标

- 住宅直连时，上游住宅代理网关能够看到你本机宽带的出口 IP；标准 SOCKS5 RFC 1929 认证本身为明文，请仅连接可信住宅网关。
- 开源未公证 `.dmg` 不绕过或禁用 macOS SIP（System Integrity Protection）。
- 如发现安全漏洞或防泄露旁路问题，请勿在公开 Issue 披露可被直接利用的敏感凭据，可通过仓库安全通道私下报告。
