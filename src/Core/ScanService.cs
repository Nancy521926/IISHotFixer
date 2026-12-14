using System;
using System.Collections.Generic;
using System.Text;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>检测编排：把 OS / .NET / IIS 三个检测器组合成完整快照。</summary>
    public sealed class ScanService
    {
        private readonly IOsRegistryReader _osReader;
        private readonly INetFxRegistryReader _netFxReader;
        private readonly IFileInspector _files;
        private readonly IIisInspector _iis;
        private readonly string _windowsDir;

        public ScanService(IOsRegistryReader osReader, INetFxRegistryReader netFxReader,
                           IFileInspector files, IIisInspector iis, string windowsDir = null)
        {
            _osReader = osReader ?? throw new ArgumentNullException("osReader");
            _netFxReader = netFxReader ?? throw new ArgumentNullException("netFxReader");
            _files = files ?? throw new ArgumentNullException("files");
            _iis = iis ?? throw new ArgumentNullException("iis");
            _windowsDir = windowsDir;
        }

        public ScanSnapshot Scan()
        {
            var os = new OsDetector(_osReader).Detect();
            var frameworks = new FrameworkDetector(_netFxReader, _files, _windowsDir)
                .Detect(os.Profile, os.IsProfileUncertain);
            var iis = new IisDetector(_iis).Detect();

            return new ScanSnapshot
            {
                ScannedAtUtc = DateTime.UtcNow,
                MachineName = Environment.MachineName,
                Os = os,
                Iis = iis,
                Frameworks = frameworks
            };
        }
    }

    /// <summary>根据扫描快照生成修复方案列表（仅针对 Vulnerable 分支）。</summary>
    public static class FixPlanBuilder
    {
        public static List<PatchPlan> Build(ScanSnapshot snapshot)
        {
            var plans = new List<PatchPlan>();
            if (snapshot == null || snapshot.Frameworks == null) return plans;
            foreach (var f in snapshot.Frameworks)
            {
                if (f.Risk != RiskLevel.Vulnerable) continue;
                var plan = PatchCatalog.BuildPlan(snapshot.Os.Profile, f.Branch, f.FileVersion);
                if (plan != null) plans.Add(plan);
            }
            return plans;
        }
    }

    /// <summary>检测报告生成（纯文本，供 UI 展示/导出）。</summary>
    public static class ReportGenerator
    {
        public static string Generate(ScanSnapshot snapshot)
        {
            var sb = new StringBuilder();
            sb.AppendLine(L.Get("report.title"));
            sb.AppendLine("========================================");
            sb.AppendLine(L.Get("report.host") + snapshot.MachineName);
            sb.AppendLine(L.Get("report.time") + snapshot.ScannedAtUtc.ToString("u"));
            sb.AppendLine();
            sb.AppendLine(L.Get("report.section.os"));
            sb.AppendLine("  " + snapshot.Os);
            sb.AppendLine(L.Get("report.profileReason") + snapshot.Os.ProfileReason);
            if (snapshot.Os.IsProfileUncertain)
                sb.AppendLine(L.Get("report.profileUncertain"));
            if (PatchCatalog.IsOutOfSupport(snapshot.Os.Profile))
                sb.AppendLine(L.Get("report.osUnsupported"));
            sb.AppendLine();
            sb.AppendLine(L.Get("report.section.iis"));
            sb.AppendLine(L.Get("report.iisInstalled") + (snapshot.Iis.IisInstalled ? L.Get("text.yes") : L.Get("text.no")));
            sb.AppendLine(L.Get("report.aspRegistered") + (snapshot.Iis.AspNetRegistered ? L.Get("text.yes") : L.Get("text.no")));
            sb.AppendLine(L.Get("report.w3svc") + snapshot.Iis.W3SvcStatus);
            sb.AppendLine("  " + snapshot.Iis.Detail);
            sb.AppendLine();
            sb.AppendLine(L.Get("report.section.framework"));
            if (snapshot.Frameworks.Count == 0)
            {
                sb.AppendLine(L.Get("report.noFramework"));
            }
            else
            {
                foreach (var f in snapshot.Frameworks)
                {
                    sb.AppendLine("  - " + f.DisplayName + "  [" + RiskText(f.Risk) + "]");
                    sb.AppendLine(L.Get("report.fileVersion") + (f.FileVersion ?? L.Get("text.unreadable")) + "  (" + f.FilePath + ")");
                    sb.AppendLine(L.Get("report.registryRelease") + f.Release + L.Get("report.registryVersion") + (f.RegistryVersion ?? L.Get("text.none")));
                    sb.AppendLine(L.Get("report.required") + (f.RequiredVersion ?? L.Get("text.none")));
                    sb.AppendLine(L.Get("report.verdict") + f.RiskReason);
                }
            }
            sb.AppendLine();
            sb.AppendLine(L.Get("report.section.conclusion"));
            sb.AppendLine(snapshot.HasVulnerability
                ? L.Get("report.vulnerable")
                : L.Get("report.safe"));
            sb.AppendLine();
            sb.AppendLine(L.Get("report.note"));
            return sb.ToString();
        }

        public static string RiskText(RiskLevel risk)
        {
            switch (risk)
            {
                case RiskLevel.Safe: return L.Get("risk.safe");
                case RiskLevel.Vulnerable: return L.Get("risk.vulnerable");
                case RiskLevel.Unknown: return L.Get("risk.unknown");
                case RiskLevel.NotInstalled: return L.Get("risk.notInstalled");
                default: return risk.ToString();
            }
        }
    }
}
