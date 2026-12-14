using System;
using System.Collections.Generic;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 补丁矩阵：微软 2026-12-08 .NET Framework 累积更新（CVE-2026-142748）。
    /// 数据来源：learn.microsoft.com 12-08 December cumulative update + CNVD/CERT 公告。
    /// 关键：3.5 分支阈值随 OS 不同；4.8.1 在 26H2 阈值特殊（4.8.10011.0）。
    /// </summary>
    public static class PatchCatalog
    {
        /// <summary>4.x 共用服务分支阈值：4.6.2 / 4.7 / 4.7.1 / 4.7.2。</summary>
        public const string Threshold47 = "4.7.4152.0";
        public const string Threshold48 = "4.8.4813.0";
        public const string Threshold481 = "4.8.9366.0";
        /// <summary>仅 Windows 11 26H2 的 4.8.1。</summary>
        public const string Threshold481_26H2 = "4.8.10011.0";
        public const string Threshold35_Base = "2.0.50727.9192";
        public const string Threshold35_1809 = "2.0.50727.9077";
        public const string Threshold35_1607 = "2.0.50727.8990";

        private const string UpdateNotesRoot =
            "https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update";
        private const string CatalogSearchRoot =
            "https://www.catalog.update.microsoft.com/Search.aspx?q=";

        /// <summary>
        /// 根据 OS 画像返回 3.5 分支应达到的修复基线。
        /// </summary>
        public static string Threshold35(OsProfile profile)
        {
            switch (profile)
            {
                case OsProfile.Win10_1607_Server2016:
                    return Threshold35_1607;
                case OsProfile.Win10_1809_Server2019:
                    return Threshold35_1809;
                default:
                    return Threshold35_Base;
            }
        }

        /// <summary>
        /// 根据 OS 画像 + 分支返回修复基线版本。无法判定时返回 null。
        /// </summary>
        public static string GetRequiredVersion(OsProfile profile, FrameworkBranch branch)
        {
            switch (branch)
            {
                case FrameworkBranch.Net35:
                    return Threshold35(profile);
                case FrameworkBranch.Net462:
                case FrameworkBranch.Net47:
                case FrameworkBranch.Net471:
                case FrameworkBranch.Net472:
                    return Threshold47;
                case FrameworkBranch.Net48:
                    return Threshold48;
                case FrameworkBranch.Net481:
                    return profile == OsProfile.Win11_26H2 ? Threshold481_26H2 : Threshold481;
                default:
                    return null;
            }
        }

        /// <summary>
        /// 判断该 OS 画像是否在微软 2026-12-08 更新矩阵的覆盖范围内。
        /// Win11 21H2/22H2/23H2 与更早的 LegacyUnsupported 均已停止支持，官方本次无对应更新。
        /// </summary>
        public static bool IsOutOfSupport(OsProfile profile)
        {
            switch (profile)
            {
                case OsProfile.Win11_21H2:
                case OsProfile.Win11_22H2:
                case OsProfile.Win11_23H2:
                case OsProfile.LegacyUnsupported:
                case OsProfile.Unknown:
                    return true;
                default:
                    return false;
            }
        }

        /// <summary>
        /// 画像不确定时使用的保守基线：取同一分支在所有 OS 上最严格（最高）的阈值，
        /// 避免"实际受影响却被判安全"的漏报。当前仅 4.8.1 存在 26H2/其它 OS 的阈值差异。
        /// </summary>
        public static string GetConservativeRequiredVersion(FrameworkBranch branch)
        {
            switch (branch)
            {
                case FrameworkBranch.Net35: return Threshold35_Base;   // 9192 为三档中最高
                case FrameworkBranch.Net462:
                case FrameworkBranch.Net47:
                case FrameworkBranch.Net471:
                case FrameworkBranch.Net472: return Threshold47;
                case FrameworkBranch.Net48: return Threshold48;
                case FrameworkBranch.Net481: return Threshold481_26H2; // 10011 > 9366，取最严格
                default: return null;
            }
        }

        /// <summary>
        /// 根据 OS 画像 + 分支构造修复方案。这是工具"动态给下载包"的核心。
        /// </summary>
        public static PatchPlan BuildPlan(OsProfile profile, FrameworkBranch branch, string currentVersion)
        {
            string required = GetRequiredVersion(profile, branch);
            if (required == null) return null;

            var plan = new PatchPlan();
            plan.Branch = branch;
            plan.DisplayName = VersionUtil.DisplayName(branch);
            plan.RequiredVersion = required;
            plan.CurrentVersion = currentVersion;
            plan.OsProfileName = OsDetector.ProfileName(profile);
            plan.OfficialPageUrl = UpdateNotesRoot;
            plan.RequiresRestart = true;
            plan.Note = string.Empty;

            // 已停止支持的 OS：微软 2026-12-08 矩阵不提供对应更新。
            // 绝不能借用其它 OS 的 KB（会导致 WUA 搜不到、离线包装不上），明确提示升级。
            if (IsOutOfSupport(profile))
            {
                plan.KbNumber = null;
                plan.CatalogSearchUrl = null;
                plan.SuggestedFileName = null;
                plan.RequiresRestart = false;
                plan.Note = L.Get("patch.note.unsupported");
                return plan;
            }

            // KB 与包类型：来自微软汇总表（按 OS + .NET 版本）。
            // OS 层 KB 仅用于"提供更新"，真正安装的是 .NET 版本组件包，此处统一指向 .NET 组件 KB。
            string kb;
            switch (profile)
            {
                case OsProfile.Win10_1607_Server2016:
                    kb = (branch == FrameworkBranch.Net48) ? "5137295" : "5134786";
                    break;
                case OsProfile.Win10_1809_Server2019:
                    kb = (branch == FrameworkBranch.Net35 || branch == FrameworkBranch.Net472) ? "5137290" : "5137289";
                    break;
                case OsProfile.Win10_21H2:
                case OsProfile.Win10_22H2:
                    kb = (branch == FrameworkBranch.Net481) ? "5137285" : "5137288";
                    break;
                case OsProfile.Win11_21H2:
                case OsProfile.Win11_22H2:
                case OsProfile.Win11_23H2:
                case OsProfile.Win11_24H2_25H2_Server2025:
                    kb = "5137282";
                    break;
                case OsProfile.Server2022:
                    kb = (branch == FrameworkBranch.Net481) ? "5137284" : "5137287";
                    break;
                case OsProfile.Win11_26H1:
                    kb = (branch == FrameworkBranch.Net35) ? "5138063" : "5137297";
                    if (branch == FrameworkBranch.Net35)
                        plan.Note = L.Get("patch.note.26h1");
                    break;
                case OsProfile.Win11_26H2:
                    kb = "5137299";
                    plan.Note = L.Get("patch.note.26h2");
                    break;
                default:
                    kb = null;
                    plan.Note = L.Get("patch.note.unknown");
                    break;
            }

            plan.KbNumber = kb;
            if (!string.IsNullOrEmpty(kb))
            {
                plan.OfficialPageUrl = "https://support.microsoft.com/help/" + kb;
                plan.CatalogSearchUrl = CatalogSearchRoot + Uri.EscapeDataString("KB" + kb);
                plan.SuggestedFileName = "KB" + kb + ".msu";
            }
            plan.PackageKind = PackageKind.Ms;
            return plan;
        }

        /// <summary>
        /// 完整性自检：确保每个 (OsProfile, 受影响分支) 都能生成含 KB 与基线的方案。
        /// 用于自测，防止数据表出现空洞。
        /// </summary>
        public static List<string> ValidateAll()
        {
            var errors = new List<string>();
            OsProfile[] profiles = (OsProfile[])Enum.GetValues(typeof(OsProfile));
            FrameworkBranch[] branches = (FrameworkBranch[])Enum.GetValues(typeof(FrameworkBranch));
            foreach (OsProfile p in profiles)
            {
                if (p == OsProfile.Unknown) continue;
                foreach (FrameworkBranch b in branches)
                {
                    string required = GetRequiredVersion(p, b);
                    if (string.IsNullOrEmpty(required))
                    {
                        errors.Add(L.Format("patch.val.missingBaseline", p, b));
                        continue;
                    }
                    if (VersionUtil.Parse(required) == null)
                        errors.Add(L.Format("patch.val.malformed", p, b, required));

                    var plan = BuildPlan(p, b, "0.0.0.0");
                    if (plan == null)
                    {
                        errors.Add(L.Format("patch.val.noPlan", p, b));
                    }
                    else if (IsOutOfSupport(p))
                    {
                        // 已停服 OS：必须明确"无补丁"且不得携带任何 KB，防止错误更新被安装
                        if (!string.IsNullOrEmpty(plan.KbNumber))
                            errors.Add(L.Format("patch.val.unsupportedHasKb", p, b));
                        if (string.IsNullOrEmpty(plan.Note))
                            errors.Add(L.Format("patch.val.unsupportedNoNote", p, b));
                    }
                    else if (string.IsNullOrEmpty(plan.KbNumber))
                    {
                        errors.Add(L.Format("patch.val.noKb", p, b));
                    }
                }
            }
            // 关键特例显式断言
            if (GetRequiredVersion(OsProfile.Win11_26H2, FrameworkBranch.Net481) != Threshold481_26H2)
                errors.Add(L.Get("patch.val.26h2") + Threshold481_26H2);
            if (GetRequiredVersion(OsProfile.Win11_24H2_25H2_Server2025, FrameworkBranch.Net481) != Threshold481)
                errors.Add(L.Get("patch.val.24h2") + Threshold481);
            if (Threshold35(OsProfile.Win10_1607_Server2016) != Threshold35_1607)
                errors.Add(L.Get("patch.val.1607"));
            if (Threshold35(OsProfile.Win10_1809_Server2019) != Threshold35_1809)
                errors.Add(L.Get("patch.val.1809"));
            // 保守基线必须是各分支的最严格值（不得因误判 OS 而降低阈值）
            if (GetConservativeRequiredVersion(FrameworkBranch.Net481) != Threshold481_26H2)
                errors.Add(L.Get("patch.val.conservative481"));
            if (VersionUtil.Compare(GetConservativeRequiredVersion(FrameworkBranch.Net481),
                                    GetRequiredVersion(OsProfile.Win11_24H2_25H2_Server2025, FrameworkBranch.Net481)) <= 0)
                errors.Add(L.Get("patch.val.conservativeTooLow"));
            return errors;
        }
    }
}
