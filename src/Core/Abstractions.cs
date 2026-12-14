using System;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>OS 注册表读取抽象（测试可注入假实现）。</summary>
    public interface IOsRegistryReader
    {
        string GetString(string keyPath, string valueName);
        int GetInt(string keyPath, string valueName);
    }

    /// <summary>.NET Framework 检测所需的注册表读取抽象。同时覆盖 32/64 位注册表视图。</summary>
    public interface INetFxRegistryReader
    {
        /// <summary>读取指定视图下的 DWORD，缺失返回 null。</summary>
        int? GetDword(string keyPath, string valueName, RegistryViewLite view);
        /// <summary>读取指定视图下的字符串，缺失返回 null。</summary>
        string GetString(string keyPath, string valueName, RegistryViewLite view);
        /// <summary>键是否存在。</summary>
        bool KeyExists(string keyPath, RegistryViewLite view);
    }

    /// <summary>与 Microsoft.Win32.RegistryView 对应的轻量枚举，避免 Core 依赖具体框架程序集细节。</summary>
    public enum RegistryViewLite
    {
        Default,
        Registry32,
        Registry64
    }

    /// <summary>文件信息读取抽象（文件版本 / 最后写入时间 / 是否存在）。</summary>
    public interface IFileInspector
    {
        bool FileExists(string path);
        string GetFileVersion(string path);
        DateTime? GetLastWriteTimeUtc(string path);
    }

    /// <summary>IIS/ASP.NET 状态读取抽象。</summary>
    public interface IIisInspector
    {
        bool IsIisInstalled();
        bool IsAspNetRegistered();
        string GetW3SvcStatus();
        string GetAspNetFeatureState();
    }

    /// <summary>HTTP 下载抽象（测试可注入假实现）。</summary>
    public interface IDownloader
    {
        void DownloadFile(string url, string destinationPath, IProgress<long> progress);
    }

    /// <summary>进程执行抽象（测试可注入假实现）。</summary>
    public interface IProcessRunner
    {
        ProcessRunResult Run(string fileName, string arguments, bool verbRunAs);
    }

    /// <summary>进程执行结果。</summary>
    public sealed class ProcessRunResult
    {
        public int ExitCode { get; set; }
        public string StandardOutput { get; set; }
        public string StandardError { get; set; }
        public bool Started { get; set; }
    }

    /// <summary>日志抽象。</summary>
    public interface ILogger
    {
        void Log(string message, LogLevel level);
    }

    public enum LogLevel
    {
        Info,
        Success,
        Warning,
        Error
    }

    /// <summary>空日志实现。</summary>
    public sealed class NullLogger : ILogger
    {
        public void Log(string message, LogLevel level) { }
    }

    /// <summary>基于委托的 IProgress 实现，便于把进度回调映射到任意委托。</summary>
    public sealed class DelegateProgress<T> : IProgress<T>
    {
        private readonly Action<T> _action;
        public DelegateProgress(Action<T> action) { _action = action; }
        public void Report(T value) { if (_action != null) _action(value); }
    }
}
