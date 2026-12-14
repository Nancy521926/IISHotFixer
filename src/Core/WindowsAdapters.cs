using System;
using System.Diagnostics;
using System.IO;
using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>基于真实注册表的 OS 读取器。</summary>
    public sealed class WindowsOsRegistryReader : IOsRegistryReader
    {
        private const string CurrentVersion = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

        public string GetString(string keyPath, string valueName)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(NormalizePath(keyPath)))
                {
                    if (key == null) return null;
                    object v = key.GetValue(valueName);
                    return v == null ? null : Convert.ToString(v);
                }
            }
            catch (SecurityException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        public int GetInt(string keyPath, string valueName)
        {
            string raw = GetString(keyPath, valueName);
            int result;
            if (int.TryParse(raw, out result)) return result;
            return 0;
        }

        /// <summary>去掉 HKEY_LOCAL_MACHINE\ 前缀，OpenSubKey 只接受子键路径。</summary>
        private static string NormalizePath(string keyPath)
        {
            if (string.IsNullOrEmpty(keyPath)) return keyPath;
            string p = keyPath.TrimStart('\\');
            string[] prefixes = { @"HKEY_LOCAL_MACHINE\", @"HKLM\", @"HKEY_LOCAL_MACHINE/", @"HKLM/" };
            foreach (string prefix in prefixes)
            {
                if (p.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return p.Substring(prefix.Length);
            }
            return p;
        }
    }

    /// <summary>基于真实注册表的 .NET Framework 读取器，显式区分 32/64 位视图。</summary>
    public sealed class WindowsNetFxRegistryReader : INetFxRegistryReader
    {
        private static RegistryView ToView(RegistryViewLite view)
        {
            switch (view)
            {
                case RegistryViewLite.Registry32: return RegistryView.Registry32;
                case RegistryViewLite.Registry64: return RegistryView.Registry64;
                default: return RegistryView.Default;
            }
        }

        public int? GetDword(string keyPath, string valueName, RegistryViewLite view)
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, ToView(view)))
                using (var key = baseKey.OpenSubKey(keyPath))
                {
                    if (key == null) return null;
                    object v = key.GetValue(valueName, null);
                    if (v == null) return null;
                    if (v is int) return (int)v;
                    int parsed;
                    if (int.TryParse(v.ToString(), out parsed)) return parsed;
                    return null;
                }
            }
            catch (Exception) { return null; }
        }

        public string GetString(string keyPath, string valueName, RegistryViewLite view)
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, ToView(view)))
                using (var sub = baseKey.OpenSubKey(keyPath))
                {
                    if (sub == null) return null;
                    object v = sub.GetValue(valueName, null);
                    return v == null ? null : v.ToString();
                }
            }
            catch (Exception) { return null; }
        }

        public bool KeyExists(string keyPath, RegistryViewLite view)
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, ToView(view)))
                using (var key = baseKey.OpenSubKey(keyPath))
                {
                    return key != null;
                }
            }
            catch (Exception) { return false; }
        }
    }

    /// <summary>基于真实文件系统的文件版本读取器。</summary>
    public sealed class WindowsFileInspector : IFileInspector
    {
        public bool FileExists(string path)
        {
            try { return File.Exists(path); }
            catch (Exception) { return false; }
        }

        public string GetFileVersion(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(path);
                return fvi.FileVersion;
            }
            catch (Exception) { return null; }
        }

        public DateTime? GetLastWriteTimeUtc(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                return File.GetLastWriteTimeUtc(path);
            }
            catch (Exception) { return null; }
        }
    }

    /// <summary>基于真实系统的 IIS / ASP.NET 状态读取器。</summary>
    public sealed class WindowsIisInspector : IIisInspector
    {
        public bool IsIisInstalled()
        {
            try
            {
                // W3SVC 服务存在即视为安装了 IIS（无论是否运行）
                using (var sc = new ServiceController("W3SVC"))
                {
                    ServiceControllerStatus st = sc.Status;
                    return true;
                }
            }
            catch (Exception)
            {
                // 服务不存在时通过注册表 InetSrv 兜底判断
                try
                {
                    using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\InetSrv"))
                        return key != null;
                }
                catch (Exception) { return false; }
            }
        }

        public bool IsAspNetRegistered()
        {
            // 检查 ASP.NET 是否是 IIS 的处理程序映射之一（通过注册表 ASP.NET 键）
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\ASP.NET"))
                {
                    if (key != null) return true;
                }
                using (var key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\WOW6432Node\Microsoft\ASP.NET"))
                {
                    return key != null;
                }
            }
            catch (Exception) { return false; }
        }

        public string GetW3SvcStatus()
        {
            try
            {
                using (var sc = new ServiceController("W3SVC"))
                    return sc.Status.ToString();
            }
            catch (Exception) { return L.Get("service.notFound"); }
        }

        public string GetAspNetFeatureState()
        {
            // IIS-ASPNET45 可选功能状态：通过 DISM 查询开销较大，这里以文件存在性近似。
            try
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string aspnetFilter = Path.Combine(winDir, "system32", "aspnet_filter.dll");
                return File.Exists(aspnetFilter) ? L.Get("service.enabled") : L.Get("service.disabled");
            }
            catch (Exception) { return L.Get("service.unknown"); }
        }
    }
}
