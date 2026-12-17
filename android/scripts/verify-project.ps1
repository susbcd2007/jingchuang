# 净窗 Android 静态完整性、安全防漏与 APK 产物核验脚本
$ErrorActionPreference = 'Continue'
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
    'settings.gradle.kts',
    'build.gradle.kts',
    'gradle.properties',
    'gradle\libs.versions.toml',
    'gradlew.bat',
    'gradlew',
    '.gitignore',
    'README.md',
    '.github\workflows\android-build.yml',
    'jing-core\build.gradle.kts',
    'app\build.gradle.kts',
    'app\proguard-rules.pro',
    'app\libs\hev-socks5-tunnel-2.21.0.aar',
    'app\src\main\AndroidManifest.xml',
    'app\src\main\kotlin\com\jingchuang\android\tunnel\JingVpnService.kt',
    'app\src\main\kotlin\com\jingchuang\android\tunnel\HevConfigBuilder.kt',
    'app\src\main\kotlin\com\jingchuang\android\storage\AndroidKeystoreCredentialStore.kt',
    'app\src\main\kotlin\com\jingchuang\android\browser\IsolatedBrowserEngine.kt'
)
foreach ($rel in $required) {
    $full = Join-Path $root $rel
    Check "关键文件存在: $rel" (Test-Path -LiteralPath $full) "缺失 $full"
}

# 2. 校验官方 hev-socks5-tunnel 2.21.0 AAR SHA-256 完整性
$aarPath = Join-Path $root 'app\libs\hev-socks5-tunnel-2.21.0.aar'
if (Test-Path -LiteralPath $aarPath) {
    $expectedHash = '1BBDF035CF1185BCFF63A3C8396B4949CFF8CF385023D3F4D16DFF786902AD34'
    $actualHash = (Get-FileHash -LiteralPath $aarPath -Algorithm SHA256).Hash
    Check "hev-socks5-tunnel 2.21.0 AAR SHA-256 一致" ($actualHash -eq $expectedHash) "实际=$actualHash"
}

# 3. 校验 HevConfigBuilder 生成模板 100% 纯 ASCII
$hevFile = Join-Path $root 'app\src\main\kotlin\com\jingchuang\android\tunnel\HevConfigBuilder.kt'
$hevText = Get-Content -LiteralPath $hevFile -Raw -Encoding UTF8
if ($hevText -match '"""([\s\S]*?)"""') {
    $yamlBody = $Matches[1]
    $hasNonAscii = [System.Text.RegularExpressions.Regex]::IsMatch($yamlBody, '[^\x00-\x7F]')
    Check "HevConfigBuilder YAML 模板为纯 ASCII" (-not $hasNonAscii) "检测到非 ASCII 字符"
} else {
    Check "HevConfigBuilder YAML 模板可解析" $false "未找到多行 YAML 模板"
}

# 4. 校验 AndroidManifest 安全边界（禁用备份、禁止明文流量、声明 VPN 服务权限）
$manifestPath = Join-Path $root 'app\src\main\AndroidManifest.xml'
$manifestText = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8
Check "AndroidManifest 禁用云备份 allowBackup=false" ($manifestText -match 'android:allowBackup="false"') "缺失 allowBackup=false"
Check "AndroidManifest 禁止明文流量 usesCleartextTraffic=false" ($manifestText -match 'android:usesCleartextTraffic="false"') "缺失 usesCleartextTraffic=false"
Check "AndroidManifest 声明 BIND_VPN_SERVICE 与 Always-On" ($manifestText -match 'BIND_VPN_SERVICE' -and $manifestText -match 'SUPPORTS_ALWAYS_ON') "VPN 服务声明不完整"

# 5. 扫描全部 Kotlin 源码无硬编码私钥/凭据
$ktFiles = Get-ChildItem -LiteralPath $root -Recurse -Filter '*.kt' | Where-Object { $_.FullName -notmatch '\\build\\' }
Check "Kotlin 源码与测试文件数 >= 25" ($ktFiles.Count -ge 25) "当前仅 $($ktFiles.Count) 个"
$secretHits = New-Object System.Collections.Generic.List[string]
foreach ($kf in $ktFiles) {
    $c = Get-Content -LiteralPath $kf.FullName -Raw -Encoding UTF8
    if ($c -match 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY') {
        $secretHits.Add($kf.FullName)
    }
}
Check "源码零私钥/硬编码凭据扫描" ($secretHits.Count -eq 0) ($secretHits -join '; ')

# 6. 校验已构建的 Release APK（含 ABI .so 覆盖与 apksigner 签名校验）
$releaseApk = Join-Path $root 'dist\JingChuang-Android-v1.0.0-release.apk'
if (Test-Path -LiteralPath $releaseApk) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($releaseApk)
    $entries = $zip.Entries | ForEach-Object { $_.FullName }
    $zip.Dispose()

    foreach ($abi in @('arm64-v8a', 'armeabi-v7a', 'x86_64')) {
        $soPath = "lib/$abi/libhev-socks5-tunnel.so"
        Check "Release APK 内含原生库: $soPath" ($entries -contains $soPath) "缺失 $soPath"
    }

    $apksigner = 'E:\android-dev\sdk\build-tools\35.0.0\apksigner.bat'
    if (Test-Path $apksigner) {
        $env:JAVA_HOME = 'E:\android-dev\jdk17'
        $sigOut = & $apksigner verify --print-certs $releaseApk 2>&1
        Check "Release APK apksigner 签名有效" ($LASTEXITCODE -eq 0) ($sigOut -join ' | ')
    }
} else {
    Write-Host "[WARN] 尚未在 dist/ 找到 Release APK，跳过产物内容核验（请先运行 scripts\build-apk.ps1）。" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "核验完成：通过 $passes 项，失败 $($failures.Count) 项。" -ForegroundColor Cyan
if ($failures.Count -gt 0) {
    exit 1
}
exit 0
