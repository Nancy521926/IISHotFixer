using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace IISHotFixer.Core
{
    /// <summary>
    /// 离线补丁包索引：扫描程序目录下 patches\ 里预置的 .msu / .cab / .exe，
    /// 按文件名中的 KB 号与修复方案匹配，供内网无外网环境直接离线安装。
    /// </summary>
    public static class OfflinePackageStore
    {
        private static readonly string[] Extensions = { ".msu", ".cab", ".exe" };
        private static readonly Regex KbPattern = new Regex(@"kb\s*(\d{6,8})", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>默认补丁包目录：&lt;程序目录&gt;\patches。</summary>
        public static string DefaultDirectory
        {
            get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory ?? ".", "patches"); }
        }

        /// <summary>目录不存在则创建（失败静默，由调用方按是否存在判断）。</summary>
        public static string EnsureDirectory(string dir)
        {
            if (string.IsNullOrWhiteSpace(dir)) return dir;
            try { if (!Directory.Exists(dir)) Directory.CreateDirectory(dir); }
            catch { }
            return dir;
        }

        /// <summary>从文件名解析 KB 号（如 windows10.0-kb5137282-x64.msu → 5137282），没有则返回 null。</summary>
        public static string DetectKb(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return null;
            Match m = KbPattern.Match(Path.GetFileName(path) ?? string.Empty);
            return m.Success ? m.Groups[1].Value : null;
        }

        /// <summary>列出目录里所有候选补丁包（按文件名排序）。</summary>
        public static List<string> ListPackages(string dir)
        {
            var list = new List<string>();
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return list;
            try
            {
                foreach (string f in Directory.GetFiles(dir))
                {
                    string ext = Path.GetExtension(f).ToLowerInvariant();
                    if (Array.IndexOf(Extensions, ext) >= 0) list.Add(f);
                }
            }
            catch { }
            list.Sort(StringComparer.OrdinalIgnoreCase);
            return list;
        }

        /// <summary>按计划的 KB 号在目录里查匹配包；KB 为空时返回 null。</summary>
        public static string FindFor(PatchPlan plan, string dir)
        {
            if (plan == null || string.IsNullOrEmpty(plan.KbNumber)) return null;
            foreach (string f in ListPackages(dir))
            {
                string kb = DetectKb(f);
                if (kb != null && kb == plan.KbNumber) return f;
            }
            return null;
        }

        /// <summary>把目录中匹配到的本地包写进计划的 LocalPackage；返回匹配上的数量。</summary>
        public static int AttachLocalPackages(IEnumerable<PatchPlan> plans, string dir)
        {
            int n = 0;
            if (plans == null) return 0;
            foreach (PatchPlan p in plans)
            {
                if (p == null) continue;
                string f = FindFor(p, dir);
                p.LocalPackage = f;
                if (f != null) n++;
            }
            return n;
        }
    }
}
