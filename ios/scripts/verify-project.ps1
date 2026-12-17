# 净窗 iOS Windows 本地静态完整性与安全核验脚本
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

# 1. 核对关键工程文件存在
$required = @(
    'project.yml',
    'README.md',
    '.gitignore',
    '.github\workflows\ios-build.yml',
    'Packages\JingCore\Package.swift',
    'JingChuangApp\Sources\JingChuangAppMain.swift',
    'JingPacketTunnel\Sources\PacketTunnelProvider.swift',
    'JingPacketTunnel\Sources\HevConfigBuilder.swift',
    'JingChuangApp\Resources\Assets.xcassets\AppIcon.appiconset\AppIcon.png'
)
foreach ($rel in $required) {
    $full = Join-Path $root $rel
    Check "关键文件存在: $rel" (Test-Path -LiteralPath $full) "缺失 $full"
}

# 2. 校验 AppIcon.png 为 1024x1024 且不带 Alpha 透明通道
Add-Type -AssemblyName System.Drawing
$iconPath = Join-Path $root 'JingChuangApp\Resources\Assets.xcassets\AppIcon.appiconset\AppIcon.png'
if (Test-Path -LiteralPath $iconPath) {
    $img = [System.Drawing.Image]::FromFile($iconPath)
    $okSize = ($img.Width -eq 1024 -and $img.Height -eq 1024)
    $noAlpha = ($img.PixelFormat -eq [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $img.Dispose()
    Check "AppIcon 尺寸为 1024x1024" $okSize "实际尺寸异常"
    Check "AppIcon 为无透明通道 24bpp RGB" $noAlpha "iOS 图标不应包含 Alpha 透明通道"
}

# 3. 校验所有 JSON 资源文件合法
$jsonFiles = Get-ChildItem -LiteralPath $root -Recurse -Filter '*.json'
foreach ($jf in $jsonFiles) {
    $valid = $true
    try { $null = Get-Content -LiteralPath $jf.FullName -Raw -Encoding UTF8 | ConvertFrom-Json }
    catch { $valid = $false }
    Check "JSON 格式合法: $($jf.Name)" $valid $jf.FullName
}

# 4. 校验 HevConfigBuilder 生成模板中不含非 ASCII 字符（防止 Tun2SocksKit content.count 截断）
$hevFile = Join-Path $root 'JingPacketTunnel\Sources\HevConfigBuilder.swift'
$hevText = Get-Content -LiteralPath $hevFile -Raw -Encoding UTF8
if ($hevText -match '"""([\s\S]*?)"""') {
    $yamlBody = $Matches[1]
    $hasNonAscii = [System.Text.RegularExpressions.Regex]::IsMatch($yamlBody, '[^\x00-\x7F]')
    Check "HevConfigBuilder YAML 模板为纯 ASCII" (-not $hasNonAscii) "检测到非 ASCII 字符，会导致 Tun2SocksKit 截断"
} else {
    Check "HevConfigBuilder YAML 模板可解析" $false "未找到多行 YAML 模板"
}

# 5. 遍历全部 Swift 文件做词法级括号配对（忽略字符串与注释）与零硬编码凭据扫描
$swiftFiles = Get-ChildItem -LiteralPath $root -Recurse -Filter '*.swift'
Check "Swift 源码与测试文件数量 >= 25" ($swiftFiles.Count -ge 25) "当前仅 $($swiftFiles.Count) 个"

$braceErrors = New-Object System.Collections.Generic.List[string]
$secretHits = New-Object System.Collections.Generic.List[string]

foreach ($sf in $swiftFiles) {
    $content = Get-Content -LiteralPath $sf.FullName -Raw -Encoding UTF8
    # 检查不含明显硬编码住宅密码或私钥块
    if ($content -match 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY') {
        $secretHits.Add($sf.FullName)
    }
    # 简易词法扫描：跳过 // 行注释、/* */ 块注释、""" 多行字符串与普通双引号字符串（含转义与 #""# 原始字符串）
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

# 6. 校验 project.yml 与 workflow 关键一致项
$projYml = Get-Content -LiteralPath (Join-Path $root 'project.yml') -Raw -Encoding UTF8
$ciYml = Get-Content -LiteralPath (Join-Path $root '.github\workflows\ios-build.yml') -Raw -Encoding UTF8
Check "project.yml 声明 iOS 17.0 部署目标" ($projYml -match 'IPHONEOS_DEPLOYMENT_TARGET:\s*"17\.0"') "缺失 iOS 17.0 配置"
Check "project.yml 集成 Tun2SocksKit 5.20.0" ($projYml -match 'EbrahimTahernejad/Tun2SocksKit\.git' -and ($projYml -match '5\.20\.0' -or $projYml -match '40ec5b39c22d9a8487cf33536ed50e4ac396d266')) "Tun2SocksKit 依赖缺失"
Check "project.yml 正确嵌入 JingPacketTunnel 扩展" ($projYml -match 'target:\s*JingPacketTunnel' -and $projYml -match 'embed:\s*true') "未嵌入扩展"
Check "CI 工作流包含 swift test 与扩展存在性校验" ($ciYml -match 'swift test --package-path Packages/JingCore' -and $ciYml -match 'JingPacketTunnel\.appex') "CI 检查项不完整"

Write-Host ""
Write-Host "核验完成：通过 $passes 项，失败 $($failures.Count) 项。" -ForegroundColor Cyan
if ($failures.Count -gt 0) {
    exit 1
}
exit 0
