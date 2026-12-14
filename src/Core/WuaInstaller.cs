using System;
using System.Collections;
using System.Reflection;
using System.Runtime.InteropServices;

namespace IISHotFixer.Core
{
    /// <summary>
    /// 通过 Windows Update Agent (WUA) COM API 的后期绑定（纯反射，无程序集引用、无 NuGet）
    /// 按 KB 编号搜索并安装更新。这是"一键修复"最可靠的实现：由 Windows 自己决定
    /// 下载 URL、体系结构与适用性，无需抓取脆弱的 Update Catalog 页面。
    /// </summary>
    public sealed class WuaInstaller
    {
        /// <summary>搜索指定 KB 是否可用于本机（未安装且适用）。</summary>
        public WuaSearchResult Search(string kbNumber)
        {
            var result = new WuaSearchResult();
            if (string.IsNullOrWhiteSpace(kbNumber)) return result;
            try
            {
                object session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session"));
                object searcher = Invoke(session, "CreateUpdateSearcher");
                // 注意：WUA 搜索条件不支持 KBArticleID 过滤（会报 0x80240032 WU_E_INVALID_CRITERIA），
                // 只能先用合法条件拉取未安装的软件更新，再在本地按 KBArticleIDs 属性匹配。
                object searchResult = Invoke(searcher, "Search", SoftwareCriteria);
                object updates = Get(searchResult, "Updates");
                int count = Convert.ToInt32(Get(updates, "Count"));
                for (int i = 0; i < count; i++)
                {
                    object u = Index(updates, i);
                    if (!UpdateHasKb(u, kbNumber)) continue;
                    result.FoundCount++;
                    if (result.FirstTitle == null) result.FirstTitle = Convert.ToString(Get(u, "Title"));
                }
                ReleaseCom(searchResult); ReleaseCom(searcher); ReleaseCom(session);
            }
            catch (Exception ex)
            {
                Exception inner = Unwrap(ex);
                result.Error = inner.Message;
            }
            return result;
        }

        /// <summary>
        /// 按 KB 编号下载并安装更新。返回安装结果（含是否需要重启）。
        /// </summary>
        public InstallResult Install(string kbNumber, IProgress<string> progress)
        {
            var result = new InstallResult();
            object session = null, searcher = null, searchResult = null, updates = null;
            object coll = null, downloader = null, downloadJob = null, installer = null, job = null;
            try
            {
                if (progress != null) progress.Report(L.Get("wua.connecting") + kbNumber + " ...");
                session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session"));
                searcher = Invoke(session, "CreateUpdateSearcher");
                searchResult = Invoke(searcher, "Search", SoftwareCriteria);
                updates = Get(searchResult, "Updates");
                int count = Convert.ToInt32(Get(updates, "Count"));

                // 本地按 KBArticleIDs 过滤，组装只含目标 KB 的更新集合
                coll = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.UpdateColl"));
                int matched = 0;
                for (int i = 0; i < count; i++)
                {
                    object u = Index(updates, i);
                    if (!UpdateHasKb(u, kbNumber)) continue;
                    Invoke(coll, "Add", new object[] { u });
                    matched++;
                }
                if (matched == 0)
                {
                    result.Success = false;
                    result.Message = L.Get("wua.notFound") + kbNumber +
                        L.Get("wua.notFoundTail");
                    return result;
                }

                if (progress != null) progress.Report(L.Get("wua.found") + matched + L.Get("wua.foundTail"));

                // 先下载（Install 前必须已完成下载）
                downloader = Invoke(session, "CreateUpdateDownloader");
                Set(downloader, "Updates", coll);
                downloadJob = Invoke(downloader, "Download");
                int drc = Convert.ToInt32(Get(downloadJob, "ResultCode"));
                if (drc != 2 && drc != 3)
                {
                    result.Success = false;
                    result.ExitCode = drc;
                    result.Message = "KB" + kbNumber + L.Get("wua.fail") + " (下载 ResultCode=" + drc + ")";
                    return result;
                }

                // 安装：IUpdateSession.CreateUpdateInstaller + Updates = 过滤后的集合
                installer = Invoke(session, "CreateUpdateInstaller");
                Set(installer, "Updates", coll);
                job = Invoke(installer, "Install");
                int rc = Convert.ToInt32(Get(job, "ResultCode"));
                bool reboot = false;
                try { reboot = Convert.ToBoolean(Get(job, "RebootRequired")); } catch (Exception) { }
                result.ExitCode = rc;
                // IInstallationResult.ResultCode (OperationResultCode): 2=成功, 3=成功但有错误, 4=失败, 5=中止
                switch (rc)
                {
                    case 2:
                        result.Success = true; result.RestartRequired = reboot;
                        result.Message = "KB" + kbNumber + (reboot ? L.Get("wua.restart") : L.Get("wua.success"));
                        break;
                    case 3:
                        result.Success = true; result.RestartRequired = reboot;
                        result.Message = "KB" + kbNumber + " 安装完成但部分组件有错误 (ResultCode=3)";
                        break;
                    default:
                        result.Success = false;
                        result.Message = "KB" + kbNumber + L.Get("wua.fail") + " (ResultCode=" + rc + ")";
                        break;
                }
            }
            catch (Exception ex)
            {
                result.Success = false;
                Exception inner = Unwrap(ex);
                COMException cex = inner as COMException;
                if (cex != null)
                {
                    result.ExitCode = cex.ErrorCode;
                    result.Message = L.Get("wua.comFail") + cex.Message + " (HRESULT=0x" + cex.ErrorCode.ToString("X8") + ")";
                }
                else
                {
                    result.Message = L.Get("wua.exception") + ex.Message +
                        (inner != ex ? " -> " + inner.GetType().Name + ": " + inner.Message : "");
                }
            }
            finally
            {
                ReleaseCom(job); ReleaseCom(installer); ReleaseCom(downloadJob); ReleaseCom(downloader); ReleaseCom(coll);
                ReleaseCom(updates); ReleaseCom(searchResult); ReleaseCom(searcher); ReleaseCom(session);
            }
            return result;
        }

        /// <summary>检查指定 KB 是否已经安装在本机（包括已安装、等待重启生效的更新）。</summary>
        public bool IsInstalled(string kbNumber)
        {
            if (string.IsNullOrWhiteSpace(kbNumber)) return false;
            string kb = kbNumber.Trim();
            if (kb.StartsWith("KB", StringComparison.OrdinalIgnoreCase)) kb = kb.Substring(2);

            // 1) WUA 已安装更新（Windows Update / WUA 安装的更新）
            object session = null, searcher = null, searchResult = null, updates = null;
            try
            {
                session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session"));
                searcher = Invoke(session, "CreateUpdateSearcher");
                searchResult = Invoke(searcher, "Search", InstalledCriteria);
                updates = Get(searchResult, "Updates");
                int count = Convert.ToInt32(Get(updates, "Count"));
                for (int i = 0; i < count; i++)
                {
                    if (UpdateHasKb(Index(updates, i), kb)) return true;
                }
            }
            catch (Exception) { }
            finally
            {
                ReleaseCom(updates); ReleaseCom(searchResult); ReleaseCom(searcher); ReleaseCom(session);
            }

            // 2) Win32_QuickFixEngineering（Get-HotFix）：手动安装的更新（如 .NET 累积更新）不一定出现在 WUA 已安装列表
            try
            {
                string query = "SELECT HotFixID FROM Win32_QuickFixEngineering WHERE HotFixID = 'KB" + kb + "'";
                using (var qfe = new System.Management.ManagementObjectSearcher(query))
                using (var results = qfe.Get())
                {
                    foreach (System.Management.ManagementBaseObject item in results)
                    {
                        using (item)
                        {
                            return true;
                        }
                    }
                }
            }
            catch (Exception) { }

            // 3) CBS 包注册表（部分手动安装的更新不会进入 QFE / WUA 已安装结果）
            try
            {
                using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages"))
                {
                    if (key != null)
                    {
                        foreach (string name in key.GetSubKeyNames())
                        {
                            if (NameHasKb(name, kb)) return true;
                        }
                    }
                }
            }
            catch (Exception) { }

            return false;
        }

        private static bool NameHasKb(string name, string kb)
        {
            string token = "KB" + kb;
            int idx = 0;
            while ((idx = name.IndexOf(token, idx, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                int end = idx + token.Length;
                if (end >= name.Length || !char.IsDigit(name[end])) return true;
                idx = end;
            }
            return false;
        }

        /// <summary>WUA 合法搜索条件：已安装的软件更新。</summary>
        private const string InstalledCriteria = "IsInstalled=1 and Type='Software'";

        /// <summary>WUA 合法搜索条件（不能带 KBArticleID，否则报 0x80240032）。</summary>
        private const string SoftwareCriteria = "IsInstalled=0 and Type='Software'";

        /// <summary>判断某条 WUA 更新是否对应指定 KB：优先读 KBArticleIDs 属性，兜底看标题。</summary>
        private static bool UpdateHasKb(object update, string kbNumber)
        {
            try
            {
                object kbs = Get(update, "KBArticleIDs");
                int n = kbs == null ? 0 : Convert.ToInt32(Get(kbs, "Count"));
                for (int i = 0; i < n; i++)
                {
                    string v = Convert.ToString(Index(kbs, i));
                    if (string.Equals(v, kbNumber, StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
            catch (Exception) { }
            try
            {
                string title = Convert.ToString(Get(update, "Title")) ?? string.Empty;
                return title.IndexOf("KB" + kbNumber, StringComparison.OrdinalIgnoreCase) >= 0;
            }
            catch (Exception) { return false; }
        }

        // ---- 后期绑定辅助 ----
        private static Exception Unwrap(Exception ex)
        {
            while (ex is TargetInvocationException && ex.InnerException != null) ex = ex.InnerException;
            return ex;
        }
        private static object Invoke(object target, string method, params object[] args)
        {
            return target.GetType().InvokeMember(method, BindingFlags.InvokeMethod, null, target, args);
        }
        private static object Get(object target, string property)
        {
            return target.GetType().InvokeMember(property, BindingFlags.GetProperty, null, target, null);
        }
        private static void Set(object target, string property, object value)
        {
            target.GetType().InvokeMember(property, BindingFlags.SetProperty, null, target, new[] { value });
        }
        private static object Index(object target, int index)
        {
            return target.GetType().InvokeMember("Item", BindingFlags.GetProperty, null, target, new object[] { index });
        }
        private static void ReleaseCom(object obj)
        {
            if (obj != null && Marshal.IsComObject(obj))
            {
                try { Marshal.ReleaseComObject(obj); } catch (Exception) { }
            }
        }
    }

    public sealed class WuaSearchResult
    {
        public int FoundCount { get; set; }
        public string FirstTitle { get; set; }
        public string Error { get; set; }
    }
}
