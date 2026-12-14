using System;
using System.IO;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 修复流程编排：获取（在线下载/离线导入）→ 数字签名校验 → 静默安装 → 安装结果。
    /// 所有外部动作通过接口注入，便于测试中替换假实现。
    /// </summary>
    public sealed class FixService
    {
        private readonly IDownloader _downloader;
        private readonly IProcessRunner _runner;
        private readonly SignatureVerifier _verifier;

        public FixService(IDownloader downloader, IProcessRunner runner)
        {
            _downloader = downloader ?? throw new ArgumentNullException("downloader");
            _runner = runner ?? throw new ArgumentNullException("runner");
            _verifier = new SignatureVerifier();
        }

        /// <summary>判断输入是本地路径还是 URL。</summary>
        public static bool IsLocalFile(string source)
        {
            if (string.IsNullOrWhiteSpace(source)) return false;
            if (Uri.TryCreate(source, UriKind.Absolute, out Uri uri) &&
                (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
                return false;
            return File.Exists(source);
        }

        /// <summary>
        /// 获取补丁包：source 可为本地路径（离线导入）或 http(s) URL（在线下载）。
        /// </summary>
        public PackageAcquireResult Acquire(string source, string destinationPath, IProgress<long> progress)
        {
            var result = new PackageAcquireResult();
            try
            {
                if (IsLocalFile(source))
                {
                    if (!string.Equals(Path.GetFullPath(source), Path.GetFullPath(destinationPath), StringComparison.OrdinalIgnoreCase))
                        File.Copy(source, destinationPath, true);
                    result.Success = true;
                    result.LocalPath = destinationPath;
                    result.Message = L.Get("fix.local") + source;
                }
                else
                {
                    Uri uri;
                    if (!Uri.TryCreate(source, UriKind.Absolute, out uri) ||
                        (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
                    {
                        result.Success = false;
                        result.Message = L.Get("fix.unknownSource") + source;
                        return result;
                    }
                    string dir = Path.GetDirectoryName(destinationPath);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                    _downloader.DownloadFile(source, destinationPath, progress);
                    result.Success = true;
                    result.LocalPath = destinationPath;
                    result.Message = L.Get("fix.remote") + source;
                }
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = L.Get("fix.acquireFail") + ex.Message;
            }
            return result;
        }

        /// <summary>校验数字签名（微软签名 + 未被篡改）。</summary>
        public SignatureResult VerifySignature(string path)
        {
            return _verifier.Verify(path);
        }

        /// <summary>静默安装（提权由调用方依据 PrivilegeHelper 决定；安装器会传 verbRunAs）。</summary>
        public InstallResult Install(string path, PackageKind kind, bool elevate)
        {
            return new Installer(_runner).Install(path, kind, elevate);
        }
    }
}
