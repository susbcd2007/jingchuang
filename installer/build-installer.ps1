[CmdletBinding()]
param(
    [string]$OutFile,
    [string]$AppExe,
    [switch]$SkipAppBuild
)
$ErrorActionPreference = 'Stop'
$compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler)) { throw '需要 Windows x64 和 .NET Framework 4.8。' }

$repoRoot = Split-Path -Parent $PSScriptRoot
$appExe = if ($AppExe) { $AppExe } else { Join-Path $repoRoot '净窗.exe' }
$iconFile = Join-Path $repoRoot 'src\Jing.ico'
$manifestFile = Join-Path $repoRoot 'src\app.manifest'

if (-not $SkipAppBuild -or -not (Test-Path -LiteralPath $appExe)) {
    & (Join-Path $repoRoot 'src\build.ps1') -OutFile $appExe | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "主程序编译失败，退出码 $LASTEXITCODE" }
}
if (-not (Test-Path -LiteralPath $appExe)) { throw "未找到主程序：$appExe" }

$distDir = Join-Path $repoRoot 'dist'
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$output = if ($OutFile) { $OutFile } else { Join-Path $distDir '净窗-Windows-v2.8.0-安装程序.exe' }

$flags = @(
    '/nologo', '/platform:x64', '/codepage:65001', '/optimize+',
    '/warn:4', '/warnaserror+',
    '/target:winexe', '/main:JingSetup.Program',
    "/win32manifest:$manifestFile",
    "/win32icon:$iconFile",
    "/resource:$appExe,JingPayload.exe",
    "/resource:$iconFile,JingIcon.ico",
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Drawing.dll'
)
& $compiler @flags "/out:$output" (Join-Path $PSScriptRoot 'Setup.cs')
if ($LASTEXITCODE -ne 0) { throw "安装程序编译失败，退出码 $LASTEXITCODE" }
Write-Output $output
