using System;
using System.IO;
using System.Net;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>基于 WebClient 的真实下载器，支持进度回调与 TLS1.2。</summary>
    public sealed class HttpDownloader : IDownloader
    {
        public HttpDownloader()
        {
            // 微软更新站点要求 TLS1.2
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            }
            catch (Exception) { }
        }

        public void DownloadFile(string url, string destinationPath, IProgress<long> progress)
        {
            if (string.IsNullOrEmpty(url)) throw new ArgumentException(L.Get("http.emptyUrl"), "url");
            string dir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);

            using (var client = new WebClient())
            {
                client.Headers[HttpRequestHeader.UserAgent] = "DotNet.NemesIIS.Hot.Fix/1.0";
                if (progress != null)
                {
                    client.DownloadProgressChanged += (s, e) => progress.Report(e.BytesReceived);
                }
                client.DownloadFile(new Uri(url), destinationPath);
            }
            if (progress != null)
            {
                try
                {
                    long len = new FileInfo(destinationPath).Length;
                    progress.Report(len);
                }
                catch (Exception) { }
            }
        }
    }

    /// <summary>基于 System.Diagnostics.Process 的真实进程执行器。</summary>
    public sealed class SystemProcessRunner : IProcessRunner
    {
        public ProcessRunResult Run(string fileName, string arguments, bool verbRunAs)
        {
            var result = new ProcessRunResult();
            var psi = new System.Diagnostics.ProcessStartInfo();
            psi.FileName = fileName;
            psi.Arguments = arguments;
            psi.UseShellExecute = verbRunAs;
            if (verbRunAs)
            {
                psi.Verb = "runas";
            }
            else
            {
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
            }

            using (var process = new System.Diagnostics.Process())
            {
                process.StartInfo = psi;
                try
                {
                    if (!process.Start()) return result;
                    result.Started = true;
                    if (!verbRunAs)
                    {
                        result.StandardOutput = process.StandardOutput.ReadToEnd();
                        result.StandardError = process.StandardError.ReadToEnd();
                    }
                    process.WaitForExit();
                    result.ExitCode = process.ExitCode;
                }
                catch (System.ComponentModel.Win32Exception ex)
                {
                    // 用户取消 UAC：错误码 1223
                    result.ExitCode = ex.NativeErrorCode;
                    result.StandardError = ex.Message;
                }
                catch (Exception ex)
                {
                    result.ExitCode = -1;
                    result.StandardError = ex.Message;
                }
            }
            return result;
        }
    }
}
