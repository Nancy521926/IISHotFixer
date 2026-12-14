# Generate src\UI\AppIcon.ico (multi-size, PNG-encoded entries) for IISHotFixer.
# Design: rounded blue tile + white shield + check mark (fixed / verified).
param(
    [string]$Out = (Join-Path $PSScriptRoot '..\src\UI\AppIcon.ico'),
    [string]$Preview = ''
)
Add-Type -AssemblyName System.Drawing

$sizes = @(16, 20, 24, 32, 40, 48, 64, 128, 256)

function Draw-Icon([int]$S) {
    $bmp = New-Object System.Drawing.Bitmap($S, $S, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $f = [single]$S
    # --- rounded tile background ---
    $pad = $f * 0.03
    $rect = New-Object System.Drawing.RectangleF($pad, $pad, ($f - 2 * $pad), ($f - 2 * $pad))
    $rad = $f * 0.22
    $bgPath = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = [single]($rad * 2)
    $bgPath.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $bgPath.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
    $bgPath.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
    $bgPath.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
    $bgPath.CloseFigure()
    $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, [System.Drawing.Color]::FromArgb(255, 47, 124, 240), [System.Drawing.Color]::FromArgb(255, 17, 61, 156), 60.0)
    $g.FillPath($bgBrush, $bgPath)

    # --- white shield ---
    $sh = New-Object System.Drawing.Drawing2D.GraphicsPath
    $sh.StartFigure()
    $sh.AddLine($f * 0.50, $f * 0.13, $f * 0.78, $f * 0.22)
    $sh.AddBezier($f * 0.78, $f * 0.22, $f * 0.78, $f * 0.50, $f * 0.75, $f * 0.67, $f * 0.50, $f * 0.87)
    $sh.AddBezier($f * 0.50, $f * 0.87, $f * 0.25, $f * 0.67, $f * 0.22, $f * 0.50, $f * 0.22, $f * 0.22)
    $sh.CloseFigure()
    $white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 255, 255, 255))
    $g.FillPath($white, $sh)

    # --- blue check mark (drawn in the shield) ---
    $penW = $f * 0.105
    $checkPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 21, 74, 173), $penW)
    $checkPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $checkPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $checkPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $pts = @(
        (New-Object System.Drawing.PointF(($f * 0.335), ($f * 0.505))),
        (New-Object System.Drawing.PointF(($f * 0.455), ($f * 0.625))),
        (New-Object System.Drawing.PointF(($f * 0.675), ($f * 0.385)))
    )
    $g.DrawLines($checkPen, [System.Drawing.PointF[]]$pts)

    $g.Dispose()
    return $bmp
}

$pngs = @()
foreach ($s in $sizes) {
    $bmp = Draw-Icon $s
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngs += ,($bmp, $ms.ToArray())
    if ($Preview -and $s -eq 256) { $bmp.Save($Preview, [System.Drawing.Imaging.ImageFormat]::Png) }
    $bmp.Dispose()
}

$msOut = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($msOut)
$bw.Write([UInt16]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]; $data = $pngs[$i][1]
    $bw.Write([byte]($(if ($s -ge 256) { 0 } else { $s })))
    $bw.Write([byte]($(if ($s -ge 256) { 0 } else { $s })))
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]32)
    $bw.Write([UInt32]$data.Length)
    $bw.Write([UInt32]$offset)
    $offset += $data.Length
}
foreach ($p in $pngs) { $bw.Write([byte[]]$p[1]) }
$bw.Flush()
$outFull = [System.IO.Path]::GetFullPath($Out)
[System.IO.File]::WriteAllBytes($outFull, $msOut.ToArray())
Write-Host ("[OK] {0} {1} B, sizes: {2}" -f $outFull, $msOut.Length, ($sizes -join ','))
