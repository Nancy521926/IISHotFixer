using System;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// IIS / ASP.NET 暴露面检测。漏洞仅在实际启用经典 ASP.NET 时形成远程可利用入口。
    /// </summary>
    public sealed class IisDetector
    {
        private readonly IIisInspector _inspector;

        public IisDetector(IIisInspector inspector)
        {
            if (inspector == null) throw new ArgumentNullException("inspector");
            _inspector = inspector;
        }

        public IisInfo Detect()
        {
            var info = new IisInfo();
            info.IisInstalled = _inspector.IsIisInstalled();
            info.W3SvcStatus = _inspector.GetW3SvcStatus();
            info.AspNetFeatureState = string.Empty;
            try
            {
                info.AspNetFeatureState = _inspector.GetAspNetFeatureState();
            }
            catch (Exception)
            {
                info.AspNetFeatureState = L.Get("iis.unreadable");
            }
            info.AspNetRegistered = _inspector.IsAspNetRegistered();

            if (!info.IisInstalled)
                info.Detail = L.Get("iis.detail.none");
            else if (!info.AspNetRegistered)
                info.Detail = L.Get("iis.detail.limited");
            else
                info.Detail = L.Get("iis.detail.exposed");

            return info;
        }
    }
}
