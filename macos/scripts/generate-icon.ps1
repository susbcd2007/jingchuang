# 生成全套 macOS HIG 标准尺寸的净窗品牌图标（透明画布 + 圆角方盾留白 + 深墨青渐变 + 极简防漏四格窗棂）
param(
    [string]$OutputDir = (Join-Path $PSScriptRoot '..\JingChuangMac\Resources\Assets.xcassets\AppIcon.appiconset')
)

Add-Type -AssemblyName System.Drawing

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

# 先绘制 1024x1024 高清母版（带 macOS 标准 10% 外边距与圆角主体）
$size = 1024
$master = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($master)
$g.Clear([System.Drawing.Color]::Transparent)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic

# 柔和底部投影
$shadowPath = New-RoundedRectPath 104 126 816 816 184
$shadowBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(46, 12, 24, 32))
$g.FillPath($shadowBrush, $shadowPath)

# macOS 圆角方盾主体（824x824，居中）
$bodyRect = New-Object System.Drawing.RectangleF(100, 100, 824, 824)
$bodyPath = New-RoundedRectPath 100 100 824 824 185
$cTop = [System.Drawing.Color]::FromArgb(255, 22, 45, 58)   # #162D3A
$cBot = [System.Drawing.Color]::FromArgb(255, 0, 107, 96)   # #006B60
$bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($bodyRect, $cTop, $cBot, 135.0)

$g.SetClip($bodyPath)
$g.FillPath($bgBrush, $bodyPath)

# 左上柔和高光光晕
$glowPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$glowPath.AddEllipse(-60, -80, 760, 760)
$glowBrush = New-Object System.Drawing.Drawing2D.PathGradientBrush($glowPath)
$glowBrush.CenterColor = [System.Drawing.Color]::FromArgb(52, 140, 230, 201)
$glowBrush.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 140, 230, 201))
$g.FillPath($glowBrush, $glowPath)

# 外窗框
$framePath = New-RoundedRectPath 242 242 540 540 112
$frameFill = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(24, 255, 255, 255))
$framePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(245, 255, 255, 255), 30)
$g.FillPath($frameFill, $framePath)
$g.DrawPath($framePen, $framePath)

# 四格极简净窗窗棂（右上薄荷绿点亮，象征洁净已核验出口）
$gap = 28
$cell = 198
$x0 = 300
$y0 = 300

$paneWhite = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(236, 243, 247, 248))
$paneMuted = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(152, 224, 242, 238))
$paneMint  = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 140, 230, 201)) # #8CE6C9

$pTL = New-RoundedRectPath $x0 $y0 $cell $cell 38
$pTR = New-RoundedRectPath ($x0 + $cell + $gap) $y0 $cell $cell 38
$pBL = New-RoundedRectPath $x0 ($y0 + $cell + $gap) $cell $cell 38
$pBR = New-RoundedRectPath ($x0 + $cell + $gap) ($y0 + $cell + $gap) $cell $cell 38

$g.FillPath($paneWhite, $pTL)
$g.FillPath($paneMint,  $pTR)
$g.FillPath($paneMuted, $pBL)
$g.FillPath($paneWhite, $pBR)

# 右上窗格内的极简安全对勾
$checkPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 22, 45, 58), 22)
$checkPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$checkPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
$checkPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
$cx = $x0 + $cell + $gap
$cy = $y0
$pts = @(
    (New-Object System.Drawing.PointF(($cx + 52), ($cy + 102))),
    (New-Object System.Drawing.PointF(($cx + 88), ($cy + 138))),
    (New-Object System.Drawing.PointF(($cx + 148), ($cy + 68)))
)
$g.DrawLines($checkPen, $pts)

$g.ResetClip()

# 玻璃边缘细高光描边
$rimPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(56, 255, 255, 255), 4)
$g.DrawPath($rimPen, $bodyPath)

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$targets = @(
    @{ Name = 'icon_16x16.png';      Px = 16 },
    @{ Name = 'icon_16x16@2x.png';   Px = 32 },
    @{ Name = 'icon_32x32.png';      Px = 32 },
    @{ Name = 'icon_32x32@2x.png';   Px = 64 },
    @{ Name = 'icon_128x128.png';    Px = 128 },
    @{ Name = 'icon_128x128@2x.png'; Px = 256 },
    @{ Name = 'icon_256x256.png';    Px = 256 },
    @{ Name = 'icon_256x256@2x.png'; Px = 512 },
    @{ Name = 'icon_512x512.png';    Px = 512 },
    @{ Name = 'icon_512x512@2x.png'; Px = 1024 }
)

foreach ($t in $targets) {
    $px = $t.Px
    $outFile = Join-Path $OutputDir $t.Name
    if ($px -eq 1024) {
        $master.Save($outFile, [System.Drawing.Imaging.ImageFormat]::Png)
    } else {
        $scaled = New-Object System.Drawing.Bitmap($px, $px, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $sg = [System.Drawing.Graphics]::FromImage($scaled)
        $sg.Clear([System.Drawing.Color]::Transparent)
        $sg.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $sg.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $sg.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $sg.DrawImage($master, 0, 0, $px, $px)
        $scaled.Save($outFile, [System.Drawing.Imaging.ImageFormat]::Png)
        $sg.Dispose()
        $scaled.Dispose()
    }
}

$rimPen.Dispose(); $checkPen.Dispose()
$pTL.Dispose(); $pTR.Dispose(); $pBL.Dispose(); $pBR.Dispose()
$paneWhite.Dispose(); $paneMuted.Dispose(); $paneMint.Dispose()
$framePen.Dispose(); $frameFill.Dispose(); $framePath.Dispose()
$glowBrush.Dispose(); $glowPath.Dispose()
$bgBrush.Dispose(); $bodyPath.Dispose()
$shadowBrush.Dispose(); $shadowPath.Dispose()
$g.Dispose(); $master.Dispose()

Write-Output "Generated 10 macOS AppIcon files in: $OutputDir"
