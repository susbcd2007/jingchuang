# 净窗 Android 一键本地编译、测试与出包脚本（使用 E:\android-dev 便携工具链，不修改全局环境变量）
param(
    [switch]$SkipTests,
    [switch]$DebugOnly
)

$ErrorActionPreference = 'Continue'
$projDir = Split-Path -Parent $PSScriptRoot
$jdkRoot = if ($env:JING_JDK_HOME) { $env:JING_JDK_HOME } else { 'E:\android-dev\jdk17' }
$sdkRoot = if ($env:JING_ANDROID_SDK) { $env:JING_ANDROID_SDK } else { 'E:\android-dev\sdk' }
$gradleHome = if ($env:JING_GRADLE_HOME) { $env:JING_GRADLE_HOME } else { 'E:\android-dev\gradle-home' }
$localGradleBin = 'E:\android-dev\gradle\gradle-8.11.1\bin\gradle.bat'

if (-not (Test-Path "$jdkRoot\bin\java.exe")) {
    Write-Error "未找到便携版 JDK 17：$jdkRoot\bin\java.exe"
    exit 1
}
if (-not (Test-Path "$sdkRoot\platforms\android-35")) {
    Write-Error "未找到 Android SDK 35：$sdkRoot\platforms\android-35"
    exit 1
}

$env:JAVA_HOME = $jdkRoot
$env:ANDROID_HOME = $sdkRoot
$env:ANDROID_SDK_ROOT = $sdkRoot
$env:GRADLE_USER_HOME = $gradleHome
$env:PATH = "$jdkRoot\bin;$sdkRoot\platform-tools;$env:PATH"

$proxyFlags = @()
if ($env:HTTPS_PROXY -match 'http://([^:]+):(\d+)') {
    $h = $Matches[1]; $p = $Matches[2]
    $proxyFlags = @("-Dhttp.proxyHost=$h", "-Dhttp.proxyPort=$p", "-Dhttps.proxyHost=$h", "-Dhttps.proxyPort=$p")
    $env:GRADLE_OPTS = ($proxyFlags -join ' ')
}

# Windows 中文路径下自动通过纯 ASCII NTFS Junction 执行 Gradle/aapt2，避免测试类加载器与资源编译编码异常
$workDir = $projDir
if ([System.Text.RegularExpressions.Regex]::IsMatch($projDir, '[^\x00-\x7F]')) {
    $linkDir = 'E:\android-dev\jingchuang-link'
    if (Test-Path -LiteralPath $linkDir) {
        cmd /c rmdir "$linkDir" | Out-Null
        if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $linkDir)) {
            Write-Error "无法清理旧构建映射目录：$linkDir（退出码 $LASTEXITCODE）。"
            exit 1
        }
    }
    try {
        New-Item -ItemType Junction -Path $linkDir -Target $projDir -ErrorAction Stop | Out-Null
    } catch {
        Write-Error "创建纯 ASCII 构建映射失败：$linkDir -> $projDir ：$_"
        exit 1
    }
    if (-not (Test-Path -LiteralPath $linkDir)) {
        Write-Error "构建映射创建后不可访问：$linkDir"
        exit 1
    }
    $workDir = $linkDir
    Write-Host "已启用纯 ASCII 构建映射：$linkDir -> $projDir" -ForegroundColor DarkCyan
}

$runner = if (Test-Path $localGradleBin) { $localGradleBin } else { Join-Path $workDir 'gradlew.bat' }

Push-Location -LiteralPath $workDir -ErrorAction Stop
try {
    $tasks = @()
    if (-not $SkipTests) { $tasks += ':jing-core:test' }
    $tasks += ':app:assembleDebug'
    if (-not $DebugOnly) { $tasks += ':app:assembleRelease' }

    Write-Host "=== 执行 Gradle 任务: $($tasks -join ' ') ===" -ForegroundColor Cyan
    & $runner @tasks --no-daemon --console=plain @proxyFlags
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Gradle 构建失败（退出码 $LASTEXITCODE）。"
        exit $LASTEXITCODE
    }

    $distDir = Join-Path $projDir 'dist'
    try {
        New-Item -ItemType Directory -Force -Path $distDir -ErrorAction Stop | Out-Null
    } catch {
        Write-Error "创建产物目录失败：$distDir ：$_"
        exit 1
    }

    $debugApk = Join-Path $projDir 'app\build\outputs\apk\debug\app-debug.apk'
    if (-not (Test-Path -LiteralPath $debugApk)) {
        Write-Error "未找到构建产出的 Debug APK：$debugApk"
        exit 1
    }
    try {
        Copy-Item -LiteralPath $debugApk -Destination (Join-Path $distDir 'JingChuang-Android-v1.0.0-debug.apk') -Force -ErrorAction Stop
    } catch {
        Write-Error "复制 Debug APK 失败：$_"
        exit 1
    }

    if (-not $DebugOnly) {
        $releaseApk = Join-Path $projDir 'app\build\outputs\apk\release\app-release.apk'
        if (-not (Test-Path -LiteralPath $releaseApk)) {
            Write-Error "未找到构建产出的 Release APK：$releaseApk"
            exit 1
        }
        try {
            Copy-Item -LiteralPath $releaseApk -Destination (Join-Path $distDir 'JingChuang-Android-v1.0.0-release.apk') -Force -ErrorAction Stop
        } catch {
            Write-Error "复制 Release APK 失败：$_"
            exit 1
        }
    }

    Write-Host ""
    Write-Host "=== 构建产出（dist/） ===" -ForegroundColor Green
    Get-ChildItem -LiteralPath $distDir -Filter '*.apk' | ForEach-Object {
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
        Write-Host ("  {0}  ({1:N2} MB)  SHA256={2}" -f $_.Name, ($_.Length / 1MB), $hash)
    }
} finally {
    Pop-Location
}
