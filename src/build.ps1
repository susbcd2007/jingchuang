[CmdletBinding()]
param(
    [switch]$Tests,
    [string]$OutFile
)
$ErrorActionPreference = 'Stop'
$compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler)) { throw '需要 Windows x64 和 .NET Framework 4.8。' }
$repoRoot = Split-Path -Parent $PSScriptRoot
$files = @(
    'Program.cs', 'MainForm.cs', 'Network.cs', 'Session.cs', 'Apps.cs',
    'Firewall.cs', 'Zone.cs', 'Browser.cs', 'ExitAudit.cs', 'ExitRoute.cs',
    'Residential.cs', 'ResidentialDialog.cs', 'SecureDns.cs', 'PhysicalPath.cs', 'StunUdp.cs'
) | ForEach-Object { Join-Path $PSScriptRoot $_ }
$flags = @(
    '/nologo', '/platform:x64', '/codepage:65001', '/optimize+',
    '/warn:4', '/warnaserror+',
    "/win32manifest:$PSScriptRoot\app.manifest",
    "/win32icon:$PSScriptRoot\Jing.ico",
    '/reference:System.Web.Extensions.dll',
    '/reference:System.Security.dll'
)
if ($Tests) {
    $files += Join-Path $repoRoot 'tests\Checks.cs'
    $flags += @('/target:exe', '/main:Jing.Checks', '/define:CHECKS')
    $output = if ($OutFile) { $OutFile } else { Join-Path $repoRoot 'tests\Checks.exe' }
} else {
    $flags += @('/target:winexe', '/main:Jing.Program')
    $output = if ($OutFile) { $OutFile } else { Join-Path $repoRoot '净窗.exe' }
}
& $compiler @flags "/out:$output" @files
if ($LASTEXITCODE -ne 0) { throw "编译失败，错误码 $LASTEXITCODE" }
Write-Output $output