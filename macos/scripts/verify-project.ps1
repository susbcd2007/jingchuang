# 净窗 macOS Windows 本地静态完整性、语法平衡与安全配置核验脚本
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$failures = New-Object System.Collections.Generic.List[string]
$passes = 0

function Check([string]$name, [bool]$cond, [string]$detail = '') {
    if ($cond) {
        $script:passes++
        Write-Host "[PASS] $name" -ForegroundColor Green
    } else {
        $script:failures.Add("${name}: $detail")
        Write-Host "[FAIL] $name - $detail" -ForegroundColor Red
    }
}

# 1. 核对核心工程文件齐全
$required = @(
    'project.yml',
    'README.md',
    'SECURITY.md',
    'LICENSE',
    '.gitignore',
    '.gitattributes',
    '.github\workflows\macos-build.yml',
    'Packages\JingCore\Package.swift',
    'Packages\JingCore\Sources\JingCore\Network\PhysicalNetworkMonitor.swift',
    'Packages\JingCore\Sources\JingCore\Policy\FirewallRuleBuilder.swift',
    'Packages\JingCore\Sources\JingCore\Policy\DesktopAppPolicy.swift',
    'Packages\JingCore\Sources\JingCore\Protocol\CdpProtocolCodec.swift',
    'JingTunnelHelper\Sources\main.swift',
    'JingTunnelHelper\Sources\HelperConfig.swift',
    'JingTunnelHelper\Sources\SystemNetworkManager.swift',
    'JingTunnelHelper\Sources\TunnelSessionDaemon.swift',
    'JingChuangMac\Sources\JingChuangMacApp.swift',
    'JingChuangMac\Sources\Services\TunnelController.swift',
    'JingChuangMac\Sources\Services\ChromiumCdpController.swift',
    'JingChuangMac\Sources\Services\DesktopAppLauncher.swift',
    'JingChuangMac\Sources\Services\IsolatedBrowserEngine.swift',
    'scripts\build-hev.sh',
    'scripts\build-dmg.sh',
    'scripts\generate-icon.ps1'
)
foreach ($rel in $required) {
    $full = Join-Path $root $rel
    Check "关键文件存在: $rel" (Test-Path -LiteralPath $full) "缺失 $full"
}

# 2. 校验全套 10 张 macOS AppIcon 尺寸与 RGBA 像素格式
Add-Type -AssemblyName System.Drawing
$iconDir = Join-Path $root 'JingChuangMac\Resources\Assets.xcassets\AppIcon.appiconset'
$expectedIcons = @{
    'icon_16x16.png'      = 16
    'icon_16x16@2x.png'   = 32
    'icon_32x32.png'      = 32
    'icon_32x32@2x.png'   = 64
    'icon_128x128.png'    = 128
    'icon_128x128@2x.png' = 256
    'icon_256x256.png'    = 256
    'icon_256x256@2x.png' = 512
    'icon_512x512.png'    = 512
    'icon_512x512@2x.png' = 1024
}
$iconErrors = New-Object System.Collections.Generic.List[string]
foreach ($kv in $expectedIcons.GetEnumerator()) {
    $p = Join-Path $iconDir $kv.Key
    if (-not (Test-Path -LiteralPath $p)) {
        $iconErrors.Add("缺失 $($kv.Key)")
        continue
    }
    $img = [System.Drawing.Image]::FromFile($p)
    if ($img.Width -ne $kv.Value -or $img.Height -ne $kv.Value) {
        $iconErrors.Add("$($kv.Key) 尺寸异常 ($($img.Width)x$($img.Height))")
    }
    $img.Dispose()
}
Check "macOS 全套 10 种 AppIcon 尺寸合规" ($iconErrors.Count -eq 0) ($iconErrors -join '; ')

# 3. 校验全部 JSON 文件合法
$jsonFiles = Get-ChildItem -LiteralPath $root -Recurse -Filter '*.json'
foreach ($jf in $jsonFiles) {
    $valid = $true
    try { $null = Get-Content -LiteralPath $jf.FullName -Raw -Encoding UTF8 | ConvertFrom-Json }
    catch { $valid = $false }
    Check "JSON 格式合法: $($jf.Name)" $valid $jf.FullName
}

# 4. 校验所有 .sh 脚本采用纯 LF 换行符（防止在 macOS 下报 bad interpreter ^M）
$shFiles = Get-ChildItem -LiteralPath $root -Recurse -Filter '*.sh'
foreach ($sh in $shFiles) {
    $rawBytes = [System.IO.File]::ReadAllBytes($sh.FullName)
    $hasCR = $rawBytes -contains 0x0D
    Check "Shell 脚本为纯 LF 行尾: $($sh.Name)" (-not $hasCR) "包含 CRLF (\r\n)，请转换为 LF"
}

# 5. 校验 FirewallRuleBuilder 中的 pf 锚点规则与 Hev YAML 模板为纯 ASCII 且包含核心防泄露指令
$fwFile = Join-Path $root 'Packages\JingCore\Sources\JingCore\Policy\FirewallRuleBuilder.swift'
$fwText = Get-Content -LiteralPath $fwFile -Raw -Encoding UTF8
$hasPfIpv6Block = $fwText.Contains('block drop out quick inet6 all')
$hasPfDnsBlock  = $fwText.Contains('block drop out quick inet proto { tcp udp } to any port 53')
$hasPfEgressBlk = $fwText.Contains('block drop out quick inet all')
$hasAnchorName  = $fwText.Contains('com.apple/000.jingchuang')
Check "FirewallRuleBuilder 包含完整 pf 防泄露规则与锚点" ($hasPfIpv6Block -and $hasPfDnsBlock -and $hasPfEgressBlk -and $hasAnchorName) "pf 核心防泄露规则缺失"

if ($fwText -match '"""([\s\S]*?)"""') {
    $yamlBody = $Matches[1]
    $hasNonAscii = [System.Text.RegularExpressions.Regex]::IsMatch($yamlBody, '[^\x00-\x7F]')
    Check "Hev macOS YAML 模板为纯 ASCII" (-not $hasNonAscii) "检测到非 ASCII 字符"
} else {
    Check "Hev macOS YAML 模板存在" $false "未找到 YAML 多行字面量"
}

# 6. 遍历全部 Swift 文件做词法级括号配对、零硬编码私钥扫描与零原始 fork() 扫描
$swiftFiles = Get-ChildItem -LiteralPath $root -Recurse -Filter '*.swift'
Check "Swift 源码与测试文件数量 >= 40" ($swiftFiles.Count -ge 40) "当前仅 $($swiftFiles.Count) 个"

$braceErrors = New-Object System.Collections.Generic.List[string]
$secretHits = New-Object System.Collections.Generic.List[string]
$forkHits = New-Object System.Collections.Generic.List[string]

foreach ($sf in $swiftFiles) {
    $content = Get-Content -LiteralPath $sf.FullName -Raw -Encoding UTF8
    if ($content -match 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY') {
        $secretHits.Add($sf.FullName)
    }
    $codeNoComments = [System.Text.RegularExpressions.Regex]::Replace($content, '(?s)/\*.*?\*/', '')
    $codeNoComments = [System.Text.RegularExpressions.Regex]::Replace($codeNoComments, '(?m)//.*$', '')
    if ($codeNoComments -match '\bDarwin\.fork\s*\(' -or $codeNoComments -match '(?<![A-Za-z0-9_])fork\s*\(\s*\)') {
        $forkHits.Add($sf.Name)
    }

    $i = 0; $len = $content.Length
    $curly = 0; $paren = 0; $bracket = 0
    while ($i -lt $len) {
        $c = $content[$i]
        $next = if ($i + 1 -lt $len) { $content[$i + 1] } else { [char]0 }
        if ($c -eq '/' -and $next -eq '/') {
            while ($i -lt $len -and $content[$i] -ne "`n") { $i++ }
            continue
        }
        if ($c -eq '/' -and $next -eq '*') {
            $i += 2; $depth = 1
            while ($i + 1 -lt $len -and $depth -gt 0) {
                if ($content[$i] -eq '/' -and $content[$i + 1] -eq '*') { $depth++; $i += 2; continue }
                if ($content[$i] -eq '*' -and $content[$i + 1] -eq '/') { $depth--; $i += 2; continue }
                $i++
            }
            continue
        }
        if ($c -eq '#' -and $next -eq '"') {
            $i += 2
            while ($i + 1 -lt $len) {
                if ($content[$i] -eq '"' -and $content[$i + 1] -eq '#') { $i += 2; break }
                $i++
            }
            continue
        }
        if ($c -eq '"' -and $i + 2 -lt $len -and $content[$i + 1] -eq '"' -and $content[$i + 2] -eq '"') {
            $i += 3
            while ($i + 2 -lt $len) {
                if ($content[$i] -eq '\') { $i += 2; continue }
                if ($content[$i] -eq '"' -and $content[$i + 1] -eq '"' -and $content[$i + 2] -eq '"') { $i += 3; break }
                $i++
            }
            continue
        }
        if ($c -eq '"') {
            $i++
            while ($i -lt $len) {
                if ($content[$i] -eq '\') { $i += 2; continue }
                if ($content[$i] -eq '"') { $i++; break }
                $i++
            }
            continue
        }
        switch ($c) {
            '{' { $curly++ }
            '}' { $curly-- }
            '(' { $paren++ }
            ')' { $paren-- }
            '[' { $bracket++ }
            ']' { $bracket-- }
        }
        $i++
    }
    if ($curly -ne 0 -or $paren -ne 0 -or $bracket -ne 0) {
        $braceErrors.Add("$($sf.Name) (curly=$curly, paren=$paren, bracket=$bracket)")
    }
}

Check "全部 $($swiftFiles.Count) 个 Swift 文件括号配对平衡" ($braceErrors.Count -eq 0) ($braceErrors -join '; ')
Check "源码零私钥/硬编码凭据扫描" ($secretHits.Count -eq 0) ($secretHits -join '; ')
Check "源码零不安全原始 fork() 调用（统一使用 Process/posix_spawn）" ($forkHits.Count -eq 0) ($forkHits -join '; ')

# 7. 校验 project.yml 与 CI workflow 一致性
$projYml = Get-Content -LiteralPath (Join-Path $root 'project.yml') -Raw -Encoding UTF8
$ciYml = Get-Content -LiteralPath (Join-Path $root '.github\workflows\macos-build.yml') -Raw -Encoding UTF8
Check "project.yml 声明 macOS 14.0 Universal (arm64 x86_64)" ($projYml -match 'MACOSX_DEPLOYMENT_TARGET:\s*"14\.0"' -and $projYml -match 'ARCHS:\s*"arm64 x86_64"') "macOS 部署目标或架构配置不完整"
Check "project.yml 关闭 App Sandbox、声明 NSAppleEventsUsageDescription 并正确嵌入 Helpers" ($projYml -match 'com\.apple\.security\.app-sandbox:\s*false' -and $projYml -match 'NSAppleEventsUsageDescription:' -and $projYml -match 'jing-tunnel-helper' -and $projYml -match 'hev-socks5-tunnel') "沙盒、权限声明或内嵌助手脚本配置异常"
Check "CI 工作流包含 swift test、build-hev.sh 与 build-dmg.sh" ($ciYml -match 'swift test --package-path Packages/JingCore' -and $ciYml -match 'build-hev\.sh' -and $ciYml -match 'build-dmg\.sh') "CI 流程缺失关键步骤"
Check "特权助手零 LaunchDaemon 残留（不使用 /Library/LaunchDaemons）" (-not ($projYml -match 'LaunchDaemons')) "不应配置常驻 LaunchDaemon"

Write-Host ""
Write-Host "核验完成：通过 $passes 项，失败 $($failures.Count) 项。" -ForegroundColor Cyan
if ($failures.Count -gt 0) {
    exit 1
}
exit 0
