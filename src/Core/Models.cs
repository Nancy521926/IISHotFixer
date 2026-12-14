using System;
using System.Collections.Generic;

namespace IISHotFixer.Core
{
    /// <summary>漏洞风险判定结果。</summary>
    public enum RiskLevel
    {
        /// <summary>未检测到该 .NET 分支，不适用。</summary>
        NotInstalled,
        /// <summary>版本达到或超过修复基线，安全。</summary>
        Safe,
        /// <summary>版本低于修复基线，受漏洞影响。</summary>
        Vulnerable,
        /// <summary>无法可靠判定（版本读取失败或格式异常）。</summary>
        Unknown
    }

    /// <summary>.NET Framework 主分支。3.5 与 4.x 是两条独立的可共存产品线。</summary>
    public enum FrameworkBranch
    {
        Net35,
        Net462,
        Net47,
        Net471,
        Net472,
        Net48,
        Net481
    }

    /// <summary>操作系统画像，用于匹配 3.5/4.8.1 的不同阈值与 KB。</summary>
    public enum OsProfile
    {
        Unknown,
        Win10_1607_Server2016,
        Win10_1809_Server2019,
        Win10_21H2,
        Win10_22H2,
        Win11_21H2,
        Win11_22H2,
        Win11_23H2,
        Win11_24H2_25H2_Server2025,
        Win11_26H1,
        Win11_26H2,
        Server2022,
        /// <summary>已停止支持的旧版 Windows（Server 2008/2012 系列、Win10 1507~1803 等），官方不再提供本次更新。</summary>
        LegacyUnsupported
    }

    /// <summary>OS 画像分析结果，含不确定性标志。不确定性用于触发保守阈值与人工核对提示。</summary>
    public sealed class OsProfileAnalysis
    {
        public OsProfile Profile { get; set; }
        public string Reason { get; set; }
        /// <summary>true 表示缺少 DisplayVersion 等关键信息、只能按构建号推测，需人工核对。</summary>
        public bool Uncertain { get; set; }
    }

    /// <summary>补丁包类型。</summary>
    public enum PackageKind
    {
        Ms,      // .msu 独立更新
        Runtime  // NDPxx x64/allos 运行时安装程序 .exe
    }

    /// <summary>操作系统识别结果。</summary>
    public sealed class OsInfo
    {
        public string ProductName { get; set; }
        public string DisplayVersion { get; set; }
        public int CurrentBuild { get; set; }
        public int Ubr { get; set; }
        public bool Is64Bit { get; set; }
        public OsProfile Profile { get; set; }
        public string ProfileReason { get; set; }
        /// <summary>画像是否不确定（缺 DisplayVersion 等），为真时应按保守阈值并提示人工核对。</summary>
        public bool IsProfileUncertain { get; set; }

        public override string ToString()
        {
            return string.Format("{0} ({1}) build {2}.{3} [{4}]",
                ProductName, DisplayVersion, CurrentBuild, Ubr, Profile);
        }
    }

    /// <summary>单个 .NET Framework 分支的检测结果（证据 + 判定）。</summary>
    public sealed class FrameworkInfo
    {
        public FrameworkBranch Branch { get; set; }
        public string DisplayName { get; set; }
        /// <summary>注册表 Release DWORD（4.x）；3.5 为 0。</summary>
        public int Release { get; set; }
        /// <summary>注册表 Version 字符串（仅作展示，不作为判定依据）。</summary>
        public string RegistryVersion { get; set; }
        /// <summary>System.Web.dll 或 mscorwks.dll 的文件版本（判定依据）。</summary>
        public string FileVersion { get; set; }
        /// <summary>用于取文件版本的实际路径。</summary>
        public string FilePath { get; set; }
        /// <summary>该文件版本是否读取成功。</summary>
        public bool FileVersionReadOk { get; set; }
        /// <summary>最后一次写文件的 UTC 时间（辅助佐证）。</summary>
        public DateTime? FileLastWriteUtc { get; set; }

        public RiskLevel Risk { get; set; }
        /// <summary>本分支在该 OS 上应达到的修复基线版本。</summary>
        public string RequiredVersion { get; set; }
        public string RiskReason { get; set; }

        public override string ToString()
        {
            return string.Format("{0}: file={1} required={2} => {3}",
                DisplayName, FileVersion, RequiredVersion, Risk);
        }
    }

    /// <summary>IIS / ASP.NET 运行时状态。</summary>
    public sealed class IisInfo
    {
        public bool IisInstalled { get; set; }
        public bool AspNetRegistered { get; set; }
        public string W3SvcStatus { get; set; }
        public string AspNetFeatureState { get; set; }
        public string Detail { get; set; }
    }

    /// <summary>完整检测快照。</summary>
    public sealed class ScanSnapshot
    {
        public DateTime ScannedAtUtc { get; set; }
        public string MachineName { get; set; }
        public OsInfo Os { get; set; }
        public IisInfo Iis { get; set; }
        public List<FrameworkInfo> Frameworks { get; set; }

        public bool HasVulnerability
        {
            get
            {
                if (Frameworks == null) return false;
                foreach (var f in Frameworks)
                {
                    if (f.Risk == RiskLevel.Vulnerable) return true;
                }
                return false;
            }
        }

        public ScanSnapshot()
        {
            Frameworks = new List<FrameworkInfo>();
        }
    }

    /// <summary>针对某一受影响分支的修复方案（下载/安装所需全部信息）。</summary>
    public sealed class PatchPlan
    {
        public FrameworkBranch Branch { get; set; }
        public string DisplayName { get; set; }
        public string RequiredVersion { get; set; }
        public string CurrentVersion { get; set; }
        public string OsProfileName { get; set; }
        /// <summary>微软安全更新 KB 编号，如 5137282。</summary>
        public string KbNumber { get; set; }
        /// <summary>微软官方发布说明 / KB 支持页地址。</summary>
        public string OfficialPageUrl { get; set; }
        /// <summary>微软更新目录搜索地址（用户可手动下载）。</summary>
        public string CatalogSearchUrl { get; set; }
        /// <summary>建议的更新包文件名（用于离线导入时提示）。</summary>
        public string SuggestedFileName { get; set; }
        public PackageKind PackageKind { get; set; }
        /// <summary>安装后是否需要重启才能生效。</summary>
        public bool RequiresRestart { get; set; }
        /// <summary>补充提示（如 26H2 特殊阈值、3.5 完整产品更新等）。</summary>
        public string Note { get; set; }
        /// <summary>离线包目录 patches\ 中匹配到本计划的补丁包绝对路径（无则 null）。</summary>
        public string LocalPackage { get; set; }

        /// <summary>下拉框中显示的可读文本：分支 + KB + 修复基线。</summary>
        public override string ToString()
        {
            string kb = string.IsNullOrEmpty(KbNumber) ? "-" : "KB" + KbNumber;
            return DisplayName + "  (" + kb + "  →  " + RequiredVersion + ")";
        }
    }

    /// <summary>补丁获取结果。</summary>
    public sealed class PackageAcquireResult
    {
        public bool Success { get; set; }
        public string LocalPath { get; set; }
        public string Message { get; set; }
    }

    /// <summary>签名校验结果。</summary>
    public sealed class SignatureResult
    {
        public bool Valid { get; set; }
        public bool SignedByMicrosoft { get; set; }
        public string SignerName { get; set; }
        public string Message { get; set; }
    }

    /// <summary>安装执行结果。</summary>
    public sealed class InstallResult
    {
        public bool Success { get; set; }
        public int ExitCode { get; set; }
        public bool RestartRequired { get; set; }
        public string Message { get; set; }
    }
}
