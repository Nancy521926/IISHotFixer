using System;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 操作系统识别：读取 CurrentVersion 注册表键，综合 DisplayVersion（营销版本标签，优先）
    /// 与 CurrentBuild（构建号，兜底）映射到补丁矩阵所需的 OsProfile。
    ///
    /// 关键设计（源自覆盖审计发现的漏报风险）：
    ///  - DisplayVersion 是微软写入的版本标签（如 26H2），最权威，优先采信；
    ///  - 服务器版本用 ProductName 判定，且不被 DisplayVersion 覆盖（避免误判）；
    ///  - 客户端若 DisplayVersion 缺失且构建号落入 26H2 段（>=26300，含 28000+ 的 26H1 段），
    ///    一律按最严格的 26H2 阈值（4.8.10011.0）保守判定并标记 Uncertain=true，
    ///    宁可误报也不漏报——这是安全工具的正确取舍；
    ///  - build &lt; 14393 归为 LegacyUnsupported（官方本次更新不支持）。
    /// 数据访问通过 IOsRegistryReader 注入，便于测试中注入假数据。
    /// </summary>
    public sealed class OsDetector
    {
        private readonly IOsRegistryReader _reader;

        public OsDetector(IOsRegistryReader reader)
        {
            if (reader == null) throw new ArgumentNullException("reader");
            _reader = reader;
        }

        public OsInfo Detect()
        {
            var info = new OsInfo();
            info.ProductName = _reader.GetString(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName");
            info.DisplayVersion = _reader.GetString(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion");
            info.CurrentBuild = _reader.GetInt(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild");
            info.Ubr = _reader.GetInt(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR");
            info.Is64Bit = Environment.Is64BitOperatingSystem;

            var analysis = Analyze(info.CurrentBuild, info.ProductName, info.DisplayVersion);
            info.Profile = analysis.Profile;
            info.ProfileReason = analysis.Reason;
            info.IsProfileUncertain = analysis.Uncertain;
            return info;
        }

        /// <summary>
        /// 综合版本标签与构建号确定画像。保留此签名供仅知构建号的调用方使用（无 DisplayVersion）。
        /// </summary>
        public static OsProfile MapProfile(int build, string productName, out string reason)
        {
            var a = Analyze(build, productName, null);
            reason = a.Reason;
            return a.Profile;
        }

        /// <summary>
        /// 完整画像分析：DisplayVersion 优先，构建号兜底，模糊区保守判定。
        /// </summary>
        public static OsProfileAnalysis Analyze(int build, string productName, string displayVersion)
        {
            string product = productName ?? string.Empty;
            bool isServer = product.IndexOf("server", StringComparison.OrdinalIgnoreCase) >= 0;
            string dv = (displayVersion ?? string.Empty).Trim();
            var a = new OsProfileAnalysis();

            // ---- 服务器：ProductName 为准，构建号定版本；绝不被 DisplayVersion 覆盖 ----
            // 原因：Windows Server 2025 构建号 26100 与 Win11 24H2 相同，若被 "24H2" 之类的
            // 标签覆盖会丢失 Server 语义；Server 也无 26H2 版本，不应套用 26H2 阈值。
            if (isServer)
            {
                a.Profile = MapServer(build, out string srvReason);
                a.Reason = srvReason;
                a.Uncertain = (a.Profile == OsProfile.Unknown);
                return a;
            }

            // ---- 客户端：DisplayVersion 优先（最权威的营销版本标签）----
            if (dv.Length > 0)
            {
                if (HasToken(dv, "26H2"))
                    return Certain(OsProfile.Win11_26H2, "DisplayVersion=" + dv + L.Get("os.dv26H2"));
                if (HasToken(dv, "26H1"))
                    return Certain(OsProfile.Win11_26H1, "DisplayVersion=" + dv + L.Get("os.dv26H1"));
                if (HasToken(dv, "25H2") || HasToken(dv, "24H2"))
                    return Certain(OsProfile.Win11_24H2_25H2_Server2025, "DisplayVersion=" + dv + L.Get("os.dv24H2"));
                if (HasToken(dv, "23H2"))
                    return Certain(OsProfile.Win11_23H2, "DisplayVersion=" + dv + L.Get("os.dv23H2"));
                if (HasToken(dv, "22H2"))
                {
                    // Win10 22H2(build 19045) 与 Win11 22H2(build 22621) 同名，用构建号消歧
                    return build >= 22000
                        ? Certain(OsProfile.Win11_22H2, "DisplayVersion=22H2 + " + L.Get("os.build11"))
                        : Certain(OsProfile.Win10_22H2, "DisplayVersion=22H2 + " + L.Get("os.build10"));
                }
                if (HasToken(dv, "21H2"))
                {
                    return build >= 22000
                        ? Certain(OsProfile.Win11_21H2, "DisplayVersion=21H2 + " + L.Get("os.build11"))
                        : Certain(OsProfile.Win10_21H2, "DisplayVersion=21H2 + " + L.Get("os.build10"));
                }
                if (HasToken(dv, "1809"))
                    return Certain(OsProfile.Win10_1809_Server2019, "DisplayVersion=1809");
                if (HasToken(dv, "1607"))
                    return Certain(OsProfile.Win10_1607_Server2016, "DisplayVersion=1607");
            }

            // ---- 客户端构建号兜底 ----
            if (build >= 26300)
            {
                // 26H2 实测构建号 26300；26H1 官方为 28000+。二者阈值不同（10011 / 9366），
                // 无 DisplayVersion 时无法可靠区分，统一按更严格的 26H2 阈值，杜绝漏报。
                a.Profile = OsProfile.Win11_26H2;
                a.Reason = L.Get("os.modernFallback") + build + L.Get("os.conservative26H2");
                a.Uncertain = true;
                return a;
            }
            if (build >= 26100)
            {
                // 26100=24H2 / 26200=25H2，两者 4.8.1 阈值均为 9366，可安全确定。
                a.Profile = OsProfile.Win11_24H2_25H2_Server2025;
                a.Reason = L.Get("os.26100") + " (" + build + ")";
                a.Uncertain = false;
                return a;
            }
            if (build >= 22631) { a.Profile = OsProfile.Win11_23H2; a.Reason = L.Get("os.22631"); return a; }
            if (build >= 22621) { a.Profile = OsProfile.Win11_22H2; a.Reason = L.Get("os.22621"); return a; }
            if (build >= 22000) { a.Profile = OsProfile.Win11_21H2; a.Reason = L.Get("os.22000"); return a; }
            if (build >= 19045) { a.Profile = OsProfile.Win10_22H2; a.Reason = L.Get("os.19045"); return a; }
            if (build >= 19041) { a.Profile = OsProfile.Win10_21H2; a.Reason = L.Get("os.19041"); return a; }
            if (build >= 17763) { a.Profile = OsProfile.Win10_1809_Server2019; a.Reason = L.Get("os.17763"); return a; }
            if (build >= 14393) { a.Profile = OsProfile.Win10_1607_Server2016; a.Reason = L.Get("os.14393"); return a; }
            // 已知的真实旧构建号（主版本）：6001=Vista SP1, 7601=Win7 SP1/2008R2,
            // 9200=Win8/2012, 9600=8.1/2012R2。用 ±40 覆盖各自的 UBR/SP 变体，
            // 避免把 9999 这类无效号误归为已停服。
            if (IsLegacyBuild(build))
            {
                a.Profile = OsProfile.LegacyUnsupported;
                a.Reason = L.Get("os.legacy") + build;
                return a;
            }
            a.Profile = OsProfile.Unknown;
            a.Reason = L.Get("os.unknownBuild") + build;
            return a;
        }

        private static OsProfile MapServer(int build, out string reason)
        {
            if (build >= 26100) { reason = L.Get("os.server.ge26100"); return OsProfile.Win11_24H2_25H2_Server2025; }
            if (build >= 20348) { reason = L.Get("os.server.20348"); return OsProfile.Server2022; }
            if (build >= 17763) { reason = L.Get("os.server.17763"); return OsProfile.Win10_1809_Server2019; }
            if (build >= 14393) { reason = L.Get("os.server.14393"); return OsProfile.Win10_1607_Server2016; }
            if (IsLegacyBuild(build))
            {
                reason = L.Get("os.legacy") + build;
                return OsProfile.LegacyUnsupported;
            }
            reason = L.Get("os.server.unknown") + build;
            return OsProfile.Unknown;
        }

        /// <summary>已知旧版 Windows 主构建号（含各自 SP/UBR 变体的小幅浮动）。</summary>
        private static bool IsLegacyBuild(int build)
        {
            return Near(build, 6001) || Near(build, 7601) || Near(build, 9200) || Near(build, 9600);
        }

        private static bool Near(int build, int anchor)
        {
            return build >= anchor && build <= anchor + 40;
        }

        private static OsProfileAnalysis Certain(OsProfile profile, string reason)
        {
            return new OsProfileAnalysis { Profile = profile, Reason = reason, Uncertain = false };
        }

        /// <summary>DisplayVersion 标签分词匹配：26H2 等，避免子串误匹配（如 126H2）。</summary>
        private static bool HasToken(string dv, string token)
        {
            int i = dv.IndexOf(token, StringComparison.OrdinalIgnoreCase);
            if (i < 0) return false;
            bool leftOk = i == 0 || !char.IsDigit(dv[i - 1]);
            int end = i + token.Length;
            bool rightOk = end >= dv.Length || !char.IsDigit(dv[end]);
            return leftOk && rightOk;
        }

        /// <summary>供 UI 展示的画像名称。</summary>
        public static string ProfileName(OsProfile profile)
        {
            switch (profile)
            {
                case OsProfile.Win10_1607_Server2016: return "Windows 10 1607 / Server 2016";
                case OsProfile.Win10_1809_Server2019: return "Windows 10 1809 / Server 2019";
                case OsProfile.Win10_21H2: return "Windows 10 21H2";
                case OsProfile.Win10_22H2: return "Windows 10 22H2";
                case OsProfile.Win11_21H2: return "Windows 11 21H2 (" + L.Get("os.eolTag") + ")";
                case OsProfile.Win11_22H2: return "Windows 11 22H2 (" + L.Get("os.eolTag") + ")";
                case OsProfile.Win11_23H2: return "Windows 11 23H2 (" + L.Get("os.eolTag") + ")";
                case OsProfile.Win11_24H2_25H2_Server2025: return "Windows 11 24H2/25H2 / Server 2025";
                case OsProfile.Win11_26H1: return "Windows 11 26H1";
                case OsProfile.Win11_26H2: return "Windows 11 26H2";
                case OsProfile.Server2022: return "Windows Server 2022";
                case OsProfile.LegacyUnsupported: return L.Get("os.legacyName");
                default: return L.Get("os.unknown");
            }
        }
    }
}
