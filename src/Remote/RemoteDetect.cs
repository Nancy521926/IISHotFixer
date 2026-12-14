using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace IISHotFixer.Remote
{
    /// <summary>一条待探测目标（IP 或主机名 + 端口 + 协议）。</summary>
    public sealed class TargetSpec
    {
        public string Raw { get; set; }
        public string Host { get; set; }
        public int Port { get; set; }
        public bool Https { get; set; }

        public string Url
        {
            get { return (Https ? "https" : "http") + "://" + Host + ":" + Port + "/"; }
        }

        public string Key
        {
            get { return (Https ? "https" : "http") + "|" + Host.ToLowerInvariant() + "|" + Port; }
        }

        public override string ToString() { return Url; }
    }

    /// <summary>单个目标的探测结果。</summary>
    public sealed class RemoteResult
    {
        public TargetSpec Target { get; set; }
        public bool TcpOpen { get; set; }
        public int StatusCode { get; set; }
        public string Server { get; set; }
        public string PoweredBy { get; set; }
        public string AspNetVersion { get; set; }
        public string AspNetMvcVersion { get; set; }
        public string IisVersion { get; set; }
        public string Title { get; set; }
        public bool AspNetHandling { get; set; }
        public bool IsIis { get; set; }
        /// <summary>marker 硬证据命中（注入的 VB 真的执行了，响应头回显 X-Marker）。</summary>
        public bool Verified { get; set; }
        public string Carrier { get; set; }
        public string CarrierLabel { get; set; }
        public int TriedCarriers { get; set; }
        public string Verdict { get; set; }
        public string Note { get; set; }
        public long ElapsedMs { get; set; }

        public string HostName
        {
            get
            {
                try { return Dns.GetHostEntry(Target.Host).HostName; }
                catch { return ""; }
            }
        }
    }

    /// <summary>目标解析：IP / 主机名 / host:port / URL / CIDR。</summary>
    public static class TargetParser
    {
        public const int MaxCidrHosts = 4096;

        /// <summary>把多行文本解析成目标列表。每行一个；# 开头忽略；支持 CIDR 与 URL。</summary>
        public static List<TargetSpec> Parse(string text, int[] defaultPorts, bool scanHttpsToo, List<string> warnings)
        {
            var list = new List<TargetSpec>();
            var seen = new HashSet<string>();
            if (string.IsNullOrEmpty(text)) return list;

            string[] lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
            foreach (string rawLine in lines)
            {
                string line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                line = line.Replace(" ", "");

                if (line.IndexOf('/') > 0 && IsIpLiteral(line.Substring(0, line.IndexOf('/'))))
                {
                    foreach (string ip in ExpandCidr(line, warnings))
                    {
                        foreach (int p in defaultPorts)
                            AddUnique(list, seen, new TargetSpec { Raw = line, Host = ip, Port = p, Https = p == 443 || p == 8443 });
                        if (scanHttpsToo) AddUnique(list, seen, new TargetSpec { Raw = line, Host = ip, Port = 443, Https = true });
                    }
                    continue;
                }

                TargetSpec spec = ParseSingle(line);
                if (spec == null) continue;
                if (spec.Port > 0)
                {
                    AddUnique(list, seen, spec);
                }
                else
                {
                    foreach (int p in defaultPorts)
                    {
                        AddUnique(list, seen, new TargetSpec
                        {
                            Raw = line, Host = spec.Host, Port = p,
                            Https = p == 443 || p == 8443
                        });
                    }
                }
            }
            return list;
        }

        private static void AddUnique(List<TargetSpec> list, HashSet<string> seen, TargetSpec s)
        {
            if (string.IsNullOrEmpty(s.Host)) return;
            if (seen.Add(s.Key)) list.Add(s);
        }

        private static TargetSpec ParseSingle(string line)
        {
            if (line.IndexOf("://", StringComparison.Ordinal) > 0)
            {
                Uri uri;
                if (!Uri.TryCreate(line, UriKind.Absolute, out uri)) return null;
                bool https = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
                return new TargetSpec
                {
                    Raw = line, Host = uri.Host, Https = https,
                    Port = uri.Port > 0 ? uri.Port : (https ? 443 : 80)
                };
            }

            int colon = line.LastIndexOf(':');
            if (colon > 0 && colon < line.Length - 1)
            {
                int port;
                string host = line.Substring(0, colon);
                if (int.TryParse(line.Substring(colon + 1), out port) && port > 0 && port < 65536)
                    return new TargetSpec { Raw = line, Host = host, Port = port, Https = port == 443 || port == 8443 };
            }

            return new TargetSpec { Raw = line, Host = line, Port = 0, Https = false };
        }

        private static bool IsIpLiteral(string s)
        {
            IPAddress ip;
            return IPAddress.TryParse(s, out ip) && ip.AddressFamily == AddressFamily.InterNetwork;
        }

        /// <summary>CIDR 展开（仅 IPv4，最多 MaxCidrHosts 个）。</summary>
        public static List<string> ExpandCidr(string cidr, List<string> warnings)
        {
            var result = new List<string>();
            int slash = cidr.IndexOf('/');
            IPAddress ip;
            int bits;
            if (slash <= 0 || !IPAddress.TryParse(cidr.Substring(0, slash), out ip) || !int.TryParse(cidr.Substring(slash + 1), out bits))
            {
                if (warnings != null) warnings.Add("无法解析 CIDR：" + cidr);
                return result;
            }
            if (ip.AddressFamily != AddressFamily.InterNetwork)
            {
                if (warnings != null) warnings.Add("暂只支持 IPv4 CIDR：" + cidr);
                return result;
            }
            if (bits < 20)
            {
                if (warnings != null) warnings.Add("掩码过宽，已跳过（最多 /20）：" + cidr);
                return result;
            }

            uint mask = bits == 0 ? 0 : 0xFFFFFFFFu << (32 - bits);
            uint net = ToUInt(ip) & mask;
            int count = (int)(~(mask == 0 ? 0u : mask) + 1u);
            if (count <= 0 || count > MaxCidrHosts) count = MaxCidrHosts;
            for (int i = 0; i < count; i++) result.Add(FromUInt(net + (uint)i));
            return result;
        }

        private static uint ToUInt(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        private static string FromUInt(uint v)
        {
            return ((v >> 24) & 0xFF) + "." + ((v >> 16) & 0xFF) + "." + ((v >> 8) & 0xFF) + "." + (v & 0xFF);
        }
    }

    /// <summary>HTTP 响应快照。</summary>
    internal sealed class HttpSnapshot
    {
        public int Status;
        public WebHeaderCollection Headers;
        public string Body;
        public string Error;
        public long ElapsedMs;
    }

    /// <summary>远程探测：端口存活 + IIS/ASP.NET 指纹 + .aspx 处理能力（漏洞前提条件）。</summary>
    public static class RemoteScanner
    {
        private const string ProbeSuffix = "__nms_probe_";
        private static bool _tlsReady;

        private static void EnsureTls()
        {
            if (_tlsReady) return;
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls | SecurityProtocolType.Tls11;
            }
            catch { }
            ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };
            ServicePointManager.DefaultConnectionLimit = 64;
            _tlsReady = true;
        }

        /// <summary>对一个目标做完整探测（阻塞）。</summary>
        public static RemoteResult Probe(TargetSpec spec, int timeoutMs, bool deep)
        {
            EnsureTls();
            var result = new RemoteResult { Target = spec, Verdict = "不可达", Note = "" };
            var sw = Stopwatch.StartNew();

            result.TcpOpen = TcpProbe(spec.Host, spec.Port, timeoutMs);
            if (!result.TcpOpen)
            {
                result.ElapsedMs = sw.ElapsedMilliseconds;
                result.Note = "TCP " + spec.Port + " 不通";
                return result;
            }

            string err;
            HttpSnapshot root = Fetch(spec.Url, timeoutMs, out err);
            result.StatusCode = root.Status;
            if (!string.IsNullOrEmpty(err) && root.Status == 0)
            {
                result.Verdict = "端口开放但 HTTP 无响应";
                result.Note = err;
                result.ElapsedMs = sw.ElapsedMilliseconds;
                return result;
            }

            if (root.Headers != null)
            {
                result.Server = Header(root.Headers, "Server");
                result.PoweredBy = Header(root.Headers, "X-Powered-By");
                result.AspNetVersion = Header(root.Headers, "X-AspNet-Version");
                result.AspNetMvcVersion = Header(root.Headers, "X-AspNetMvc-Version");
            }
            result.Title = ExtractTitle(root.Body);
            result.IisVersion = ParseIisVersion(result.Server);
            result.IsIis = !string.IsNullOrEmpty(result.IisVersion);

            if (deep)
            {
                string probe = spec.Url + ProbeSuffix + Guid.NewGuid().ToString("N").Substring(0, 8) + ".aspx";
                HttpSnapshot asp = Fetch(probe, timeoutMs, out err);
                result.AspNetHandling = LooksLikeAspNet(asp);
                if (result.AspNetHandling && string.IsNullOrEmpty(result.AspNetVersion) && asp.Headers != null)
                    result.AspNetVersion = Header(asp.Headers, "X-AspNet-Version");
            }

            // 结论
            if (result.IsIis && result.AspNetHandling)
                result.Verdict = "疑似受影响（IIS + ASP.NET 可执行）";
            else if (result.IsIis)
                result.Verdict = "IIS，未确认 ASP.NET";
            else if (result.AspNetHandling)
                result.Verdict = "ASP.NET 可执行（前置条件满足）";
            else
                result.Verdict = "未见 IIS/ASP.NET 特征";

            // marker 硬证据：指纹像 ASP.NET 时，用原 PoC 的注入链逐条打载体，
            // 只有 200 + X-Marker 回显才算「已验证可注入」。
            if (deep && (result.AspNetHandling || result.IsIis))
            {
                try
                {
                    int perReq = Math.Max(2000, Math.Min(timeoutMs, 8000));
                    NemesMarker.Outcome mo = NemesMarker.Verify(spec, perReq, MarkerMaxCarriers, PreferArch, MarkerBudgetMs);
                    result.TriedCarriers = mo.Tried;
                    if (mo.Verified)
                    {
                        result.Verified = true;
                        result.Carrier = mo.Carrier;
                        result.CarrierLabel = mo.CarrierLabel;
                        result.Verdict = "已验证可注入（" + mo.CarrierLabel + "）";
                    }
                    else if (!string.IsNullOrEmpty(mo.Error))
                    {
                        result.Note = "marker: " + mo.Error + "（试 " + mo.Tried + " 条载体）";
                    }
                    else if (mo.BudgetHit)
                    {
                        result.Note = "marker 预算用尽（试 " + mo.Tried + " 条载体）";
                    }
                }
                catch (Exception ex)
                {
                    result.Note = "marker 异常：" + ex.Message;
                }
            }

            result.ElapsedMs = sw.ElapsedMilliseconds;
            return result;
        }

        /// <summary>marker 阶段最多试多少条载体（0 = 全表）。</summary>
        public static int MarkerMaxCarriers = 0;

        /// <summary>marker 阶段总预算（毫秒，0 = 不限）。</summary>
        public static int MarkerBudgetMs = 60000;

        /// <summary>优先架构 "amd64"/"x86"/null。</summary>
        public static string PreferArch = null;

        private static bool TcpProbe(string host, int port, int timeoutMs)
        {
            try
            {
                using (var client = new TcpClient())
                {
                    IAsyncResult ar = client.BeginConnect(host, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return false;
                    client.EndConnect(ar);
                    return client.Connected;
                }
            }
            catch { return false; }
        }

        private static HttpSnapshot Fetch(string url, int timeoutMs, out string error)
        {
            error = null;
            var snap = new HttpSnapshot();
            var sw = Stopwatch.StartNew();
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "GET";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.AllowAutoRedirect = false;
                req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
                req.Accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
                req.KeepAlive = false;
                req.Proxy = null;
                try { req.ServicePoint.Expect100Continue = false; } catch { }

                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    snap.Status = (int)resp.StatusCode;
                    snap.Headers = resp.Headers;
                    snap.Body = ReadHead(resp, 8192);
                }
            }
            catch (WebException wex)
            {
                var resp = wex.Response as HttpWebResponse;
                if (resp != null)
                {
                    snap.Status = (int)resp.StatusCode;
                    snap.Headers = resp.Headers;
                    try { snap.Body = ReadHead(resp, 8192); } catch { }
                }
                else
                {
                    error = wex.Status + " / " + wex.Message;
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }
            finally
            {
                snap.ElapsedMs = sw.ElapsedMilliseconds;
            }
            return snap;
        }

        private static string ReadHead(HttpWebResponse resp, int max)
        {
            try
            {
                using (Stream s = resp.GetResponseStream())
                {
                    if (s == null) return "";
                    var buf = new byte[max];
                    int n = s.Read(buf, 0, buf.Length);
                    return n <= 0 ? "" : Encoding.UTF8.GetString(buf, 0, n);
                }
            }
            catch { return ""; }
        }

        private static string Header(WebHeaderCollection h, string name)
        {
            try
            {
                string v = h[name];
                if (v == null) return "";
                v = v.Trim();
                return v.Length > 120 ? v.Substring(0, 120) : v;
            }
            catch { return ""; }
        }

        private static string ParseIisVersion(string server)
        {
            if (string.IsNullOrEmpty(server)) return "";
            int i = server.IndexOf("Microsoft-IIS/", StringComparison.OrdinalIgnoreCase);
            if (i < 0) return "";
            string v = server.Substring(i + "Microsoft-IIS/".Length).Trim();
            int end = v.IndexOf(' ');
            if (end > 0) v = v.Substring(0, end);
            return v;
        }

        private static bool LooksLikeAspNet(HttpSnapshot s)
        {
            if (s.Headers != null)
            {
                if (!string.IsNullOrEmpty(Header(s.Headers, "X-AspNet-Version"))) return true;
                if (!string.IsNullOrEmpty(Header(s.Headers, "X-AspNetMvc-Version"))) return true;
            }
            string body = s.Body ?? "";
            if (body.IndexOf("System.Web", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (body.IndexOf("ASP.NET", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (body.IndexOf("Server Error in", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        private static string ExtractTitle(string html)
        {
            if (string.IsNullOrEmpty(html)) return "";
            int a = html.IndexOf("<title", StringComparison.OrdinalIgnoreCase);
            if (a < 0) return "";
            int b = html.IndexOf('>', a);
            int c = html.IndexOf("</title", b < 0 ? a : b, StringComparison.OrdinalIgnoreCase);
            if (b < 0 || c <= b) return "";
            string t = html.Substring(b + 1, c - b - 1).Trim();
            t = t.Replace("\r", " ").Replace("\n", " ");
            return t.Length > 80 ? t.Substring(0, 80) : t;
        }

        /// <summary>按 IIS 版本推测目标 OS（仅用于给修复建议，不作为判定依据）。</summary>
        public static string GuessOsByIis(string iisVersion)
        {
            switch (iisVersion)
            {
                case "10.0": return "Windows 10 / 11 或 Server 2016+";
                case "8.5": return "Windows 8.1 / Server 2012 R2";
                case "8.0": return "Windows 8 / Server 2012";
                case "7.5": return "Windows 7 / Server 2008 R2";
                case "7.0": return "Windows Vista / Server 2008";
                default: return string.IsNullOrEmpty(iisVersion) ? "" : "IIS " + iisVersion;
            }
        }

        /// <summary>本机所有 IPv4 地址（不含回环）。</summary>
        public static List<string> LocalIPv4()
        {
            var list = new List<string>();
            try
            {
                foreach (IPAddress ip in Dns.GetHostAddresses(Dns.GetHostName()))
                {
                    if (ip.AddressFamily != AddressFamily.InterNetwork) continue;
                    string s = ip.ToString();
                    if (s.StartsWith("127.")) continue;
                    if (!list.Contains(s)) list.Add(s);
                }
            }
            catch { }
            return list;
        }
    }

    /// <summary>生成在目标机上执行的修复脚本（远程无法直装补丁，只能下发脚本）。</summary>
    public static class RepairScriptBuilder
    {
        /// <summary>写一个 PowerShell 修复脚本：检测 .NET 分支 → 提示对应 KB → 调 wusa 安装。</summary>
        public static string Build(string targetHost, string iisVersion, string aspNetVersion)
        {
            var sb = new StringBuilder();
            sb.AppendLine("# IISHotFixer / CVE-2026-142748 目标侧修复脚本");
            sb.AppendLine("# 目标：" + targetHost + "  IIS " + (string.IsNullOrEmpty(iisVersion) ? "?" : iisVersion)
                          + "  ASP.NET " + (string.IsNullOrEmpty(aspNetVersion) ? "?" : aspNetVersion));
            sb.AppendLine("# 用法：在目标机以管理员 PowerShell 执行；远程可用 WinRM：");
            sb.AppendLine("#   Invoke-Command -ComputerName " + targetHost + " -FilePath .\\Repair-IISHotFixer.ps1");
            sb.AppendLine("# 判定口径：看 System.Web.dll 文件版本，不看注册表 Version。");
            sb.AppendLine("$ErrorActionPreference = 'Stop'");
            sb.AppendLine("$root = Join-Path $env:WINDIR 'Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll'");
            sb.AppendLine("if (-not (Test-Path $root)) { $root = Join-Path $env:WINDIR 'Microsoft.NET\\Framework\\v4.0.30319\\System.Web.dll' }");
            sb.AppendLine("if (-not (Test-Path $root)) { Write-Host '[!] 未找到 System.Web.dll，目标可能未安装 .NET Framework 4.x' -ForegroundColor Yellow; exit 2 }");
            sb.AppendLine("$ver = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($root).FileVersion");
            sb.AppendLine("Write-Host ('[*] ' + $root)");
            sb.AppendLine("Write-Host ('[*] FileVersion = ' + $ver)");
            sb.AppendLine("$v = [version]($ver -replace ' built by:.*','')");
            sb.AppendLine("$base = [version]'4.8.4813.0'");
            sb.AppendLine("if ($v -ge $base) { Write-Host '[+] 已不低于 4.8 修复基线，无需打补丁' -ForegroundColor Green; exit 0 }");
            sb.AppendLine("# 4.8 分支：KB5137282(24H2/25H2/2025) / 5137284,5137287(2022) / 5137285,5137288(Win10 21H2/22H2)");
            sb.AppendLine("# 4.6.2~4.7.2 分支基线 4.7.4152.0；3.5 分支基线 2.0.50727.9192");
            sb.AppendLine("$kbs = @('5137282','5137284','5137287','5137285','5137288','5137290','5137295')");
            sb.AppendLine("foreach ($kb in $kbs) {");
            sb.AppendLine("  Write-Host ('[*] 尝试 KB' + $kb + '（不存在会自动跳过）')");
            sb.AppendLine("  $p = Start-Process wusa.exe -ArgumentList \"/install /quiet /norestart /kb:$kb\" -Wait -PassThru -ErrorAction SilentlyContinue");
            sb.AppendLine("  if ($p -and $p.ExitCode -eq 0) { Write-Host ('[+] KB' + $kb + ' 安装成功，需重启生效') -ForegroundColor Green; exit 0 }");
            sb.AppendLine("}");
            sb.AppendLine("Write-Host '[!] 未自动装上补丁，请在目标机运行本工具（本机检测页）获取精确 KB' -ForegroundColor Yellow");
            sb.AppendLine("exit 1");
            return sb.ToString();
        }
    }
}
