# 参与贡献 · Contributing to JingChuang

感谢你对 **净窗（JingChuang）** 的关注与支持！欢迎通过提交 Issue 或 Pull Request 共同完善本项目。

## 开发环境

- Windows 10 / 11 x64
- .NET Framework 4.8（使用系统自带 `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` 编译）
- Git 与 PowerShell 5.1+

## 代码规范

1. **零外部依赖**：保持纯 C# / .NET Framework 4.8 标准库与 Win32 P/Invoke 实现，不引入第三方 NuGet 包。
2. **零警告编译**：`src/build.ps1` 默认开启 `/warn:4 /warnaserror+`，请确保主程序与测试目标均无任何编译警告。
3. **安全与防泄露基线**：
   - 任何路径下均不得在未加密验证前向住宅网关之外发送域名解析或业务连接；
   - 不在日志、界面、异常信息或提交记录中输出真实公网 IP、代理端口、用户名或密码；
   - 新增 WFP 规则、网络策略或中转逻辑时，须同步在 `tests/Checks.cs` 中补充离线回归测试。
4. **编码与换行**：
   - `.cs` / `.ps1` 保持 UTF-8（`.ps1` 使用 UTF-8 BOM 以兼容 Windows PowerShell 5.1）；
   - 请遵循仓库根目录的 `.editorconfig` 配置。

## 本地验证流程

提交 Pull Request 前，请至少在本地运行并通过以下命令：

```powershell
powershell -ExecutionPolicy Bypass -File .\src\build.ps1
powershell -ExecutionPolicy Bypass -File .\src\build.ps1 -Tests
.\tests\Checks.exe
.\tests\Checks.exe --relay
.\tests\Checks.exe --udp-relay
.\tests\Checks.exe --job
```

如涉及 `MainForm.cs` 或 `ResidentialDialog.cs` 的布局改动，建议额外执行界面渲染校验：

```powershell
.\tests\Checks.exe --ui .\preview\1x 1.0
.\tests\Checks.exe --ui .\preview\1.25x 1.25
```

确认无控件重叠或裁切后，请删除临时生成的 `preview/` 目录再提交。

## Pull Request 流程

1. Fork 本仓库并基于 `main` 创建功能分支（如 `feat/...` 或 `fix/...`）。
2. 保持单次 PR 聚焦单一主题，附带清晰的改动说明与测试结果。
3. 等待 GitHub Actions CI（编译与离线测试）全部通过。
