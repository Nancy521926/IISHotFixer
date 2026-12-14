using System;
using System.Globalization;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 版本号解析与数值比较。
    /// 版本统一归一化为 4 段，逐段用有符号整数比较，避免字符串比较的字典序陷阱
    /// （例如 "4.8.9366.0" 字典序小于 "4.8.4813.0" 的反直觉问题）。
    /// </summary>
    public static class VersionUtil
    {
        /// <summary>
        /// 将版本字符串解析为 4 段整数数组；失败返回 null。
        /// 容错：允许 1~4 段，允许首尾空白，允许前导 'v'/'V'。
        /// </summary>
        public static int[] Parse(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return null;
            string s = text.Trim();
            if (s.Length > 0 && (s[0] == 'v' || s[0] == 'V')) s = s.Substring(1).Trim();
            if (s.Length == 0) return null;

            // 真实 System.Web.dll 的 FileVersion 常带后缀，例如：
            //   "4.8.10011.0 built by: 2eb33cdcc000000"
            //   "4.8.4813.0 built by: NET48REL1LAST_C"
            // 用正则提取开头的数字.数字.数字.数字（或 1~4 段）部分；若开头就是非法字符则返回 null。
            // 后缀必须以空白或字符串结尾开始，避免把 "4.8.x.1" 截断成 "4.8"。
            var match = System.Text.RegularExpressions.Regex.Match(s, @"^\d+(\.\d+){0,3}(?=\s|$)");
            if (!match.Success) return null;
            s = match.Value;

            string[] parts = s.Split('.');
            if (parts.Length < 1 || parts.Length > 4) return null;

            int[] result = new int[4];
            for (int i = 0; i < parts.Length; i++)
            {
                int value;
                if (!int.TryParse(parts[i].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out value))
                    return null;
                if (value < 0) return null;
                result[i] = value;
            }
            return result;
        }

        /// <summary>
        /// 比较 actual 是否低于 required（即受影响）。任一无法解析时抛 ArgumentException。
        /// </summary>
        public static bool IsLowerThan(string actual, string required)
        {
            int[] a = Parse(actual);
            int[] r = Parse(required);
            if (a == null) throw new ArgumentException(L.Get("version.badActual") + actual, "actual");
            if (r == null) throw new ArgumentException(L.Get("version.badRequired") + required, "required");
            return Compare(a, r) < 0;
        }

        /// <summary>逐段比较，返回 -1/0/1。</summary>
        public static int Compare(int[] a, int[] b)
        {
            if (a == null || b == null) throw new ArgumentNullException(a == null ? "a" : "b");
            for (int i = 0; i < 4; i++)
            {
                if (a[i] < b[i]) return -1;
                if (a[i] > b[i]) return 1;
            }
            return 0;
        }

        /// <summary>比较版本字符串，返回 -1/0/1；无法解析抛异常。</summary>
        public static int Compare(string a, string b)
        {
            int[] pa = Parse(a);
            int[] pb = Parse(b);
            if (pa == null) throw new ArgumentException(L.Get("version.badVersion") + a, "a");
            if (pb == null) throw new ArgumentException(L.Get("version.badVersion") + b, "b");
            return Compare(pa, pb);
        }

        /// <summary>按 Release DWORD 判定 4.x 主分支（4.5+）。返回 null 表示低于 4.6.2 或非 4.x。</summary>
        public static FrameworkBranch? ResolveBranchFromRelease(int release)
        {
            // 采用微软推荐的 >= 阈值判断，从高到低。
            // 4.8.1 的最小 Release 为 533320（Win11 22H2/23H2），533509 为 2025 Update。
            if (release >= 533320) return FrameworkBranch.Net481;
            if (release >= 528040) return FrameworkBranch.Net48;
            if (release >= 461808) return FrameworkBranch.Net472;
            if (release >= 461308) return FrameworkBranch.Net471;
            if (release >= 460798) return FrameworkBranch.Net47;
            if (release >= 394802) return FrameworkBranch.Net462;
            return null; // 4.6.1 及以下不受本漏洞影响（本漏洞从 4.6.2 起）
        }

        public static string DisplayName(FrameworkBranch branch)
        {
            switch (branch)
            {
                case FrameworkBranch.Net35: return ".NET Framework 3.5";
                case FrameworkBranch.Net462: return ".NET Framework 4.6.2";
                case FrameworkBranch.Net47: return ".NET Framework 4.7";
                case FrameworkBranch.Net471: return ".NET Framework 4.7.1";
                case FrameworkBranch.Net472: return ".NET Framework 4.7.2";
                case FrameworkBranch.Net48: return ".NET Framework 4.8";
                case FrameworkBranch.Net481: return ".NET Framework 4.8.1";
                default: return branch.ToString();
            }
        }
    }
}
