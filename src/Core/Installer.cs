using System;
using System.IO;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 补丁静默安装器。
    ///  - .msu → wusa.exe /quiet /norestart
    ///  - .exe (NDP 运行时) → /q /norestart
    /// 退出码：0=成功无需重启，3010/1641=成功需重启，1223=用户取消UAC。
    /// 安装动作在原实现里统一走提权（runas）；是否提权由调用方根据场景决定。
    /// </summary>
    public sealed class Installer
    {
        private readonly IProcessRunner _runner;

        public Installer(IProcessRunner runner)
        {
            if (runner == null) throw new ArgumentNullException("runner");
            _runner = runner;
        }

        public InstallResult Install(string packagePath, PackageKind kind, bool elevate)
        {
            var result = new InstallResult();
            if (string.IsNullOrEmpty(packagePath) || !File.Exists(packagePath))
            {
                result.Success = false;
                result.Message = L.Get("install.notFound") + packagePath;
                return result;
            }

            string fileName;
            string arguments;
            string ext = Path.GetExtension(packagePath).ToLowerInvariant();

            if (kind == PackageKind.Ms || ext == ".msu")
            {
                string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
                fileName = Path.Combine(sysDir, "wusa.exe");
                arguments = string.Format("\"{0}\" /quiet /norestart", packagePath);
            }
            else if (ext == ".exe")
            {
                fileName = packagePath;
                arguments = "/q /norestart";
            }
            else
            {
                result.Success = false;
                result.Message = L.Get("install.unsupported") + ext;
                return result;
            }

            ProcessRunResult run = _runner.Run(fileName, arguments, elevate);
            result.ExitCode = run.ExitCode;

            if (!run.Started)
            {
                result.Success = false;
                result.Message = L.Get("install.startFail") + run.StandardError;
                return result;
            }

            if (run.ExitCode == 1223)
            {
                result.Success = false;
                result.Message = L.Get("install.uacCancel");
                return result;
            }

            if (run.ExitCode == 0 || run.ExitCode == 3010 || run.ExitCode == 1641)
            {
                result.Success = true;
                result.RestartRequired = (run.ExitCode == 3010 || run.ExitCode == 1641);
                result.Message = run.ExitCode == 0
                    ? L.Get("install.success")
                    : L.Get("install.restart");
            }
            else
            {
                result.Success = false;
                result.Message = L.Format("install.fail", run.ExitCode, run.StandardError);
            }
            return result;
        }
    }
}
