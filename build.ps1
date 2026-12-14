# 编译 IISHotFixer 修复工具（net462 / WinForms，Roslyn csc 单文件直出，不依赖 MSBuild）
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = 'D:\Base\apps\dotnet3-sdk\current\sdk\3.1.426\Roslyn\bincore\csc.dll'
$fw = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319'
if (-not (Test-Path $csc)) { throw "找不到 csc: $csc" }

$out = Join-Path $root 'build\IISHotFixer.exe'
if (-not (Test-Path (Join-Path $root 'build'))) { New-Item -ItemType Directory -Path (Join-Path $root 'build') | Out-Null }

$refs = @('mscorlib', 'System', 'System.Core', 'System.Drawing', 'System.Windows.Forms', 'System.ServiceProcess', 'System.Xml', 'System.Management') |
    ForEach-Object { "/r:$fw\$_.dll" }
$files = Get-ChildItem (Join-Path $root 'src') -Recurse -Filter *.cs | ForEach-Object { $_.FullName }

$icon = Join-Path $root 'src\UI\AppIcon.ico'
$argv = @($csc, '/noconfig', '/nostdlib+', '/langversion:7.3', '/codepage:65001',
          '/target:winexe', '/platform:anycpu', '/optimize+', '/warn:1',
          "/out:$out") + $(if (Test-Path $icon) { "/win32icon:$icon"; "/resource:$icon,IISHotFixer.UI.AppIcon.ico" } else { @() }) + $refs + $files
& dotnet @argv
if ($LASTEXITCODE -ne 0) { throw "编译失败 exit=$LASTEXITCODE" }
$fi = Get-Item $out
Write-Host ("[OK] " + $fi.FullName + "  " + $fi.Length + " B  " + $fi.LastWriteTime)
