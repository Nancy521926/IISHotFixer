using System;
using System.Collections;
using System.Reflection;
using System.Runtime.InteropServices;

namespace DotNet.NemesIIS.Hot.Fix.Core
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
                // KBArticleID 查询语法由 WUA 支持，只返回适用且未安装的更新
                string query = "IsInstalled=0 and KBArticleID='" + kbNumber + "'";
                object searchResult = Invoke(searcher, "Search", query);
                object updates = Get(searchResult, "Updates");
                int count = Convert.ToInt32(Get(updates, "Count"));
                result.FoundCount = count;
                if (count > 0)
                {
                    object first = Index(updates, 0);
                    result.FirstTitle = Convert.ToString(Get(first, "Title"));
                }
                ReleaseCom(searchResult); ReleaseCom(searcher); ReleaseCom(session);
            }
            catch (Exception ex)
            {
                result.Error = ex.Message;
            }
            return result;
        }

        /// <summary>
        /// 按 KB 编号下载并安装更新。返回安装结果（含是否需要重启）。
        /// </summary>
        public InstallResult Install(string kbNumber, IProgress<string> progress)
        {
            var result = new InstallResult();
            object session = null, searcher = null, searchResult = null, updates = null, installer = null;
            try
            {
                if (progress != null) progress.Report(L.Get("wua.connecting") + kbNumber + " ...");
                session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session"));
                searcher = Invoke(session, "CreateUpdateSearcher");
                string query = "IsInstalled=0 and KBArticleID='" + kbNumber + "'";
                searchResult = Invoke(searcher, "Search", query);
                updates = Get(searchResult, "Updates");
                int count = Convert.ToInt32(Get(updates, "Count"));
                if (count == 0)
                {
                    result.Success = false;
                    result.Message = L.Get("wua.notFound") + kbNumber +
                        L.Get("wua.notFoundTail");
                    return result;
                }

                if (progress != null) progress.Report(L.Get("wua.found") + count + L.Get("wua.foundTail"));
                installer = Invoke(updates, "CreateUpdateInstaller");
                Set(installer, "IsForced", false);
                // 异步安装以便回调进度；这里用同步等待获取结果，WUA 会在内部处理下载。
                object job = Invoke(installer, "Install");
                int hresult = Convert.ToInt32(Get(job, "ResultCode"));
                // 0=成功, 1=成功需重启, 2=失败, 3=中止
                switch (hresult)
                {
                    case 0:
                        result.Success = true; result.RestartRequired = false;
                        result.Message = "KB" + kbNumber + L.Get("wua.success");
                        break;
                    case 1:
                        result.Success = true; result.RestartRequired = true;
                        result.Message = "KB" + kbNumber + L.Get("wua.restart");
                        break;
                    case 2:
                        result.Success = false;
                        result.Message = "KB" + kbNumber + L.Get("wua.fail");
                        break;
                    case 3:
                        result.Success = false;
                        result.Message = "KB" + kbNumber + L.Get("wua.abort");
                        break;
                    default:
                        result.Success = false;
                        result.Message = "KB" + kbNumber + L.Get("wua.unknown") + hresult + L.Get("wua.unknownTail");
                        break;
                }
                result.ExitCode = hresult;
            }
            catch (COMException cex)
            {
                result.Success = false;
                result.ExitCode = cex.ErrorCode;
                result.Message = L.Get("wua.comFail") + cex.Message;
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = L.Get("wua.exception") + ex.Message;
            }
            finally
            {
                ReleaseCom(installer); ReleaseCom(updates); ReleaseCom(searchResult); ReleaseCom(searcher); ReleaseCom(session);
            }
            return result;
        }

        // ---- 后期绑定辅助 ----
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
