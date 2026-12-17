# 生成 1024x1024 不透明 PNG 格式的净窗 iOS 品牌图标（深墨青渐变 + 极简防漏窗格徽标）
param(
    [string]$OutputPath = (Join-Path $PSScriptRoot '..\JingChuangApp\Resources\Assets.xcassets\AppIcon.appiconset\AppIcon.png')
)

Add-Type -AssemblyName System.Drawing

$size = 1024
$bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality

# 背景深墨蓝到深青绿渐变
$rect = New-Object System.Drawing.Rectangle(0, 0, $size, $size)
$cTop = [System.Drawing.Color]::FromArgb(22, 45, 58)      # #162D3A
$cBot = [System.Drawing.Color]::FromArgb(0, 107, 96)      # #006B60
$bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, $cTop, $cBot, 135.0)
$g.FillRectangle($bgBrush, $rect)

# 柔和高光光晕
$glowPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$glowPath.AddEllipse(-120, -160, 860, 860)
$glowBrush = New-Object System.Drawing.Drawing2D.PathGradientBrush($glowPath)
$glowBrush.CenterColor = [System.Drawing.Color]::FromArgb(42, 140, 230, 201)
$glowBrush.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 140, 230, 201))
$g.FillPath($glowBrush, $glowPath)

function New-RoundedRectPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $d = $r * 2
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return $p
}

# 外窗框（纯净白色半透玻璃质感）
$framePath = New-RoundedRectPath 196 196 632 632 132
$frameFill = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(24, 255, 255, 255))
$framePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(245, 255, 255, 255), 34)
$g.FillPath($frameFill, $framePath)
$g.DrawPath($framePen, $framePath)

# 四格极简净窗窗棂（右上角以薄荷绿点亮，象征已核验洁净出口）
$gap = 34
$cell = 232
$x0 = 263
$y0 = 263

$paneWhite = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(232, 243, 247, 248))
$paneMuted = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(148, 224, 242, 238))
$paneMint  = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 140, 230, 201)) # #8CE6C9

$pTL = New-RoundedRectPath $x0 $y0 $cell $cell 44
$pTR = New-RoundedRectPath ($x0 + $cell + $gap) $y0 $cell $cell 44
$pBL = New-RoundedRectPath $x0 ($y0 + $cell + $gap) $cell $cell 44
$pBR = New-RoundedRectPath ($x0 + $cell + $gap) ($y0 + $cell + $gap) $cell $cell 44

$g.FillPath($paneWhite, $pTL)
$g.FillPath($paneMint,  $pTR)
$g.FillPath($paneMuted, $pBL)
$g.FillPath($paneWhite, $pBR)

# 右上窗格内的极简安全对勾
$checkPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 22, 45, 58), 26)
$checkPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$checkPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
$checkPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
$cx = $x0 + $cell + $gap
$cy = $y0
$pts = @(
    (New-Object System.Drawing.PointF(($cx + 62), ($cy + 120))),
    (New-Object System.Drawing.PointF(($cx + 104), ($cy + 162))),
    (New-Object System.Drawing.PointF(($cx + 174), ($cy + 80)))
)
$g.DrawLines($checkPen, $pts)

$outDir = Split-Path -Parent $OutputPath
if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
$bmp.Save($OutputPath, [System.Drawing.Imaging.ImageFormat]::Png)

$checkPen.Dispose(); $pTL.Dispose(); $pTR.Dispose(); $pBL.Dispose(); $pBR.Dispose()
$paneWhite.Dispose(); $paneMuted.Dispose(); $paneMint.Dispose()
$framePen.Dispose(); $frameFill.Dispose(); $framePath.Dispose()
$glowBrush.Dispose(); $glowPath.Dispose(); $bgBrush.Dispose()
$g.Dispose(); $bmp.Dispose()

Write-Output "Generated icon: $OutputPath"
