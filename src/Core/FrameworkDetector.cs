using System;
using System.Collections.Generic;

namespace IISHotFixer.Core
{
    /// <summary>
    /// .NET Framework 分支识别与补丁级别检测。
    ///
    /// 关键口径（经 CVE-2026-142748 多家权威分析交叉验证）：
    ///  - 注册表 Release DWORD 只用来判定"大版本分支"（4.6.2 / 4.7 / 4.7.2 / 4.8 / 4.8.1）；
    ///  - 是否已打补丁必须看 System.Web.dll (v4.0.30319) 的文件版本 FileVersion，
    ///    或 3.5 分支的 System.Web.dll (v2.0.50727) 文件版本；
    ///  - 注册表 Version 字符串是运行时版本，会误判，仅作展示，不参与判定。
    /// </summary>
    public sealed class FrameworkDetector
    {
        private const string Net4FullKey = @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full";
        private const string Net35Key = @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5";

        private readonly INetFxRegistryReader _registry;
        private readonly IFileInspector _files;
        private readonly string _windowsDir;

        public FrameworkDetector(INetFxRegistryReader registry, IFileInspector files, string windowsDir)
        {
            if (registry == null) throw new ArgumentNullException("registry");
            if (files == null) throw new ArgumentNullException("files");
            _registry = registry;
            _files = files;
            _windowsDir = string.IsNullOrEmpty(windowsDir) ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : windowsDir;
        }

        /// <summary>
        /// 检测所有已安装且受影响范围内的 .NET 分支。
        /// </summary>
        public List<FrameworkInfo> Detect(OsProfile profile)
        {
            return Detect(profile, false);
        }

        /// <summary>
        /// 检测所有已安装且受影响范围内的 .NET 分支。
        /// uncertainProfile=true 时采用最严格基线，避免 OS 画像不确定导致漏报。
        /// </summary>
        public List<FrameworkInfo> Detect(OsProfile profile, bool uncertainProfile)
        {
            var result = new List<FrameworkInfo>();

            // ---- 3.5 分支 ----
            bool net35Installed = false;
            foreach (RegistryViewLite view in BothViews())
            {
                if (_registry.KeyExists(Net35Key, view) && _registry.GetDword(Net35Key, "Install", view) == 1)
                {
                    net35Installed = true;
                    break;
                }
            }
            if (net35Installed)
            {
                var info = new FrameworkInfo();
                info.Branch = FrameworkBranch.Net35;
                info.DisplayName = VersionUtil.DisplayName(FrameworkBranch.Net35);
                info.Release = 0;
                string regVer = null;
                foreach (RegistryViewLite view in BothViews())
                {
                    regVer = _registry.GetString(Net35Key, "Version", view);
                    if (!string.IsNullOrEmpty(regVer)) break;
                }
                info.RegistryVersion = regVer;
                // 3.5 的补丁判定看 System.Web.dll（2.0.50727 管线）文件版本：
                // KB5137299 文件清单中 mscorwks.dll 仍为 2.0.50727.9188，System.Web.dll 才升到 2.0.50727.9192
                info.FilePath = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework64", "v2.0.50727", "System.Web.dll");
                if (!_files.FileExists(info.FilePath))
                    info.FilePath = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework", "v2.0.50727", "System.Web.dll");
                ReadFileVersion(info);
                Evaluate(info, profile, uncertainProfile);
                result.Add(info);
            }

            // ---- 4.x 分支 ----
            int release = 0;
            foreach (RegistryViewLite view in BothViews())
            {
                int? r = _registry.GetDword(Net4FullKey, "Release", view);
                if (r.HasValue && r.Value > release) release = r.Value;
            }
            if (release > 0)
            {
                FrameworkBranch? branchOpt = VersionUtil.ResolveBranchFromRelease(release);
                if (branchOpt.HasValue)
                {
                    var info = new FrameworkInfo();
                    info.Branch = branchOpt.Value;
                    info.DisplayName = VersionUtil.DisplayName(branchOpt.Value);
                    info.Release = release;
                    foreach (RegistryViewLite view in BothViews())
                    {
                        info.RegistryVersion = _registry.GetString(Net4FullKey, "Version", view);
                        if (!string.IsNullOrEmpty(info.RegistryVersion)) break;
                    }
                    // 4.x 的补丁判定看 System.Web.dll（v4.0.30319）文件版本
                    info.FilePath = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework64", "v4.0.30319", "System.Web.dll");
                    if (!_files.FileExists(info.FilePath))
                        info.FilePath = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework", "v4.0.30319", "System.Web.dll");
                    ReadFileVersion(info);
                    // 若 Release 判定为 4.6.2~4.7.2，但文件版本呈现 4.8.x，说明实际已就地升级，
                    // 以文件版本主段为准修正分支（就地更新会覆盖 4.x 管线）。
                    CorrectBranchByFileVersion(info);
                    Evaluate(info, profile, uncertainProfile);
                    result.Add(info);
                }
            }

            return result;
        }

        /// <summary>读取文件版本（判定依据）与最后写入时间。</summary>
        private void ReadFileVersion(FrameworkInfo info)
        {
            string fv = _files.GetFileVersion(info.FilePath);
            if (!string.IsNullOrEmpty(fv))
            {
                info.FileVersion = fv;
                info.FileVersionReadOk = true;
            }
            else
            {
                info.FileVersion = null;
                info.FileVersionReadOk = false;
            }
            info.FileLastWriteUtc = _files.GetLastWriteTimeUtc(info.FilePath);
        }

        /// <summary>
        /// 就地升级场景：Release 可能停留在旧值但 System.Web.dll 已是新版本线。
        /// 当文件版本主次段明显高于 Release 推断分支时，以文件版本为准。
        /// 例：Release=394802(4.6.2) 但 FileVersion=4.8.4813.0 => 实际为 4.8。
        /// </summary>
        private static void CorrectBranchByFileVersion(FrameworkInfo info)
        {
            int[] fv = VersionUtil.Parse(info.FileVersion);
            if (fv == null) return;
            int major = fv[0], minor = fv[1];
            FrameworkBranch inferred = info.Branch;

            if (major >= 4 && minor >= 8)
            {
                // 4.8.x 系列。区分 4.8 与 4.8.1 需看文件版本第 3 段：
                // 4.8 修复线 4813；4.8.1 修复线 9366 / 10011。
                // 用 Release>=533320 优先，否则依据第 3 段阈值近似判断。
                if (info.Release >= 533320)
                    info.Branch = FrameworkBranch.Net481;
                else if (fv[2] >= 9000)
                    info.Branch = FrameworkBranch.Net481;
                else
                    info.Branch = FrameworkBranch.Net48;
            }
            else if (major == 4 && minor == 7)
            {
                // 4.7 服务分支，保留 Release 推断结果（4.7/4.7.1/4.7.2 共用阈值）。
            }
            info.DisplayName = VersionUtil.DisplayName(info.Branch);
        }

        /// <summary>计算单分支风险判定。</summary>
        private static void Evaluate(FrameworkInfo info, OsProfile profile, bool uncertainProfile)
        {
            string required = PatchCatalog.GetRequiredVersion(profile, info.Branch);
            // 画像不确定时取最严格基线：宁可误报"受影响"也不漏报"安全"。
            if (uncertainProfile)
            {
                string conservative = PatchCatalog.GetConservativeRequiredVersion(info.Branch);
                if (conservative != null &&
                    (required == null || VersionUtil.Compare(conservative, required) > 0))
                {
                    required = conservative;
                }
            }
            info.RequiredVersion = required;

            if (required == null)
            {
                info.Risk = RiskLevel.Unknown;
                info.RiskReason = L.Get("fw.noBaseline");
                return;
            }
            if (!info.FileVersionReadOk || string.IsNullOrEmpty(info.FileVersion))
            {
                info.Risk = RiskLevel.Unknown;
                info.RiskReason = L.Format("fw.fileReadFail", info.FilePath);
                return;
            }
            try
            {
                if (VersionUtil.IsLowerThan(info.FileVersion, required))
                {
                    info.Risk = RiskLevel.Vulnerable;
                    info.RiskReason = L.Format("fw.vulnerable", info.FileVersion, required);
                }
                else
                {
                    info.Risk = RiskLevel.Safe;
                    info.RiskReason = L.Format("fw.safe", info.FileVersion, required);
                }
            }
            catch (ArgumentException ex)
            {
                info.Risk = RiskLevel.Unknown;
                info.RiskReason = L.Get("fw.badVersion") + ex.Message;
            }
        }

        private static RegistryViewLite[] BothViews()
        {
            return new[] { RegistryViewLite.Registry64, RegistryViewLite.Registry32 };
        }
    }
}
