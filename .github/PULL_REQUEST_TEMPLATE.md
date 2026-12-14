## 改动说明

简要说明本次 PR 解决的问题或新增的能力。

## 关联 Issue

Closes #

## 改动类型

- [ ] Bug 修复
- [ ] 新功能 / 体验优化
- [ ] 安全 / 网络隔离增强
- [ ] 文档 / CI 维护

## 自查清单

- [ ] 已使用 `.\src\build.ps1` 与 `.\src\build.ps1 -Tests` 在 `/warn:4 /warnaserror+` 下零警告编译通过
- [ ] 已通过 `.\tests\Checks.exe`、`--relay`、`--udp-relay`、`--job` 全部离线测试
- [ ] 代码与提交中不包含任何真实代理 IP、端口、账号、密码或本机路径
- [ ] 如涉及界面改动，已检查多 DPI 缩放下无控件重叠或文字裁切
