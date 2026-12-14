# 一键跑测试：编 build.ps1 的产物 + 两套自包含冒烟（不联网、不需要真实 IIS）
# 用法： powershell -ExecutionPolicy Bypass -File .\test\run-tests.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$csc = 'D:\Base\apps\dotnet3-sdk\current\sdk\3.1.426\Roslyn\bincore\csc.dll'
if (-not (Test-Path $csc)) {
    $csc = (Get-ChildItem 'C:\Program Files\dotnet\sdk' -Recurse -Filter csc.dll -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match 'Roslyn\\bincore' } | Select-Object -First 1).FullName
}
if (-not $csc) { throw '找不到 Roslyn csc.dll，请改本脚本顶部的 $csc 路径' }
$fw = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319'
$refs = @('mscorlib', 'System', 'System.Core', 'System.Drawing', 'System.Windows.Forms',
          'System.ServiceProcess', 'System.Xml', 'System.Management') | ForEach-Object { "/r:$fw\$_.dll" }
$src = (Get-ChildItem (Join-Path $root 'src') -Recurse -Filter *.cs).FullName
$build = Join-Path $root 'build'
if (-not (Test-Path $build)) { New-Item -ItemType Directory -Path $build | Out-Null }

Write-Host '=== 1/4 编译主程序 ==='
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'build.ps1')

Write-Host '=== 2/4 marker 判定（正例命中 / 负例不命中，本地假服务）==='
& dotnet $csc /noconfig /nostdlib+ /langversion:7.3 /codepage:65001 /target:exe /warn:0 `
    /main:NemesMarkerTest.Program /out:$build\MarkerTest.exe @refs @src (Join-Path $root 'test\MarkerTest.cs')
if ($LASTEXITCODE -ne 0) { throw 'MarkerTest 编译失败' }
& $build\MarkerTest.exe

Write-Host '=== 3/4 目标修复方案（分支筛选 / 去重 / 链接）==='
& dotnet $csc /noconfig /nostdlib+ /langversion:7.3 /codepage:65001 /target:exe /warn:0 `
    /main:PlanTest /out:$build\PlanTest.exe @refs @src (Join-Path $root 'test\PlanTest.cs')
if ($LASTEXITCODE -ne 0) { throw 'PlanTest 编译失败' }
& $build\PlanTest.exe
if ($LASTEXITCODE -ne 0) { throw 'PlanTest 失败' }

Write-Host '=== 4/4 窗体构造冒烟 ==='
& dotnet $csc /noconfig /nostdlib+ /langversion:7.3 /codepage:65001 /target:exe /warn:0 `
    /main:UiSmoke /out:$build\UiSmoke.exe @refs @src (Join-Path $root 'test\UiSmoke.cs')
if ($LASTEXITCODE -ne 0) { throw 'UiSmoke 编译失败' }
& $build\UiSmoke.exe
Write-Host '=== 全部通过 ==='
