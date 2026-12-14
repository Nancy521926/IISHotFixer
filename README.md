# NemesIIS Toolkit

`CVE-2026-142748`（IIS + ASP.NET 的 WinSxS 载体注入）检测与修复工具：**一个 exe、零第三方依赖**，
左侧检测目标主机是否可打，右侧一键修本机 .NET Framework。

- 本机侧来源：[DotNet.NemesIIS.Hot.Fix](https://github.com/cuiwenyuan/DotNet.NemesIIS.Hot.Fix)（C# / WinForms / net462）
- 远程侧口径来源：[lubansec/CVE-2026-142748_GUI](https://github.com/lubansec/CVE-2026-142748_GUI)（原仓库只发 PyInstaller exe，无源码；本项目的检测链与载体表按解包出的原实现逐字节等价重写）

## 能力

| 模块 | 做什么 |
|---|---|
| 本机检测 | 枚举 .NET Framework 3.5 / 4.x 的 `System.Web.dll`、`mscorwks.dll` **文件版本**（不看注册表），标出受影响分支 |
| 一键修复 | 按 `PatchCatalog` 解析对应 KB，走 WUA 下载安装；非管理员自动 UAC 自提权 |
| 主机检测 | 批量目标（IP / host:port / URL / CIDR），TCP + IIS/ASP.NET 指纹 → marker 硬证据验证 |
| 目标修复脚本 | 给命中目标生成目标侧 PowerShell（文件版本基线比对 + 候选 KB + `Invoke-Command` 用法） |

### 判定分级

| 结论 | 含义 |
|---|---|
| **已验证可注入（载体名）** | 注入链真的执行了，响应头回显 `X-Marker: hackedhacked` —— 并提供命中的 WinSxS 载体路径 |
| 疑似受影响（IIS + ASP.NET 可执行） | 有 IIS 指纹且 `.aspx` 被 ASP.NET 处理，但 marker 未回显 |
| IIS，未确认 ASP.NET | 有 IIS 指纹，没探到 ASP.NET 解析 |
| ASP.NET 可执行（前置条件满足） | 无 IIS 头但 `.aspx` 被处理（IIS Express / 反代后） |
| 未见 IIS/ASP.NET 特征 / 不可达 | 活着但不是目标 / 连不上 |

只有第一档是硬证据；其余都是弱信号，别当结论用。

### 检测链要点

```
/(X(A))/<VB payload>  +  /...×8  +  /<WinSxS 载体>  +  /s×42  +  /..?  +  \..×14  ?<query>
```

- VB payload 用 U+2028 分行、弯引号当字符串定界符，`%XX` 逐字节编码（SAFE 集外全编码）；
- 尾巴 `z%05d%05d` **每次必须唯一**，否则命中 ASP.NET 编译缓存、`.cctor` 不重跑；
- 路径含 `\..` 与 `%XX`，高层 HTTP 客户端会规范化改写 → 本项目用**裸 socket 手拼请求**；
- 载体表 **35 条**（9 条 amd64 + 21 条 x86 + 5 条 netfx- 兜底），排序 amd64 与现役系统优先；
- marker 阶段有总预算（默认 60s）与单请求上限，批量扫不会被拖死。

## 快速开始

仓库里直接带了编译好的单文件：`build\NemesIIS.exe`（可直接运行，免编译）。

```powershell
# 1. 编译（只需 dotnet SDK 里的 Roslyn csc，不需要 VS / MSBuild）
powershell -ExecutionPolicy Bypass -File .\build.ps1
# 产物： build\NemesIIS.exe   （WinForms，需 .NET Framework 4.6.2+）

# 2. 跑测试（本地假服务，正例命中 + 负例不命中，不联网）
powershell -ExecutionPolicy Bypass -File .\test\run-tests.ps1
```

目标输入格式：

```
192.168.1.10                 # 只写 IP，按 80,8080 各试一次
192.168.1.10:8000            # 指定端口
http://10.0.0.5:8080/        # URL
https://iis.corp.local       # 自动 443
10.0.0.0/24                  # CIDR（上限 4096 台，掩码 < /20 跳过）
```

界面：并发 1–200（默认 16）、超时 300–20000ms（默认 3000）、深度探测开关（默认开，含 marker 验证）、
结果导出 CSV（UTF-8 带 BOM）。

> Win11 21H2/22H2/23H2 已停止支持：`PatchCatalog` 判定为无官方补丁，面板只提示升级 OS，不硬装。

## 目录

```
src/Core/    .NET 检测、KB 目录、WUA、报告（衍生自上游）
src/UI/      主窗体 + HostScanPanel（主机检测面板）
src/Remote/  TargetParser / RemoteScanner / NemesIIS.cs（载体表 + 注入链 + marker 判定）
test/        MarkerTest（正负例）/ ProbeTest / UiSmoke / run-tests.ps1
build.ps1    单文件编译脚本
```

## 已验证

- 注入 URL 与原 Python 实现**逐字节一致**：归一化随机 tail 后 `py_len=565 cs_len=565 equal=True`；
- 假服务负例：35 条载体全试、`verified=False`；正例：第 1 条即命中 `Server 2025 [amd64]`；
- 联动：`Probe deep → status=200 server=Microsoft-IIS/10.0 verdict=已验证可注入（Server 2025 [amd64]）`；
- 本机实测（Win11 22H2）：`.NET Framework 3.5 / 4.8.1` 均判定受影响，KB 为空并提示 OS 已停止支持。

## 说明

本项目用于**自有或已获授权**的资产检测与修复。marker 验证会向目标写入一次响应头，不对文件系统做任何落盘操作。
