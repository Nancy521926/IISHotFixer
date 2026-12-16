using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using IISHotFixer.Core;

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
                // 只读缓存，不在导出/渲染时做阻塞反向 DNS（否则界面会卡死）。
                // 域名目标直接显示目标域名；IP 目标是扫描时异步解析到的反向主机名，解析不到就留空，绝不填本机/源主机名。
                return RemoteScanner.ResolveHostName(Target.Host, 0);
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
        private static readonly Dictionary<string, string> HostNameCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>解析目标主机名。timeoutMs&gt;0 时最多等待指定毫秒做反向 DNS 并缓存；timeoutMs&lt;=0 只读缓存、不阻塞。</summary>
        public static string ResolveHostName(string host, int timeoutMs)
        {
            if (string.IsNullOrEmpty(host)) return "";
            IPAddress ip;
            if (!IPAddress.TryParse(host, out ip)) return host;
            lock (HostNameCache)
            {
                string cached;
                if (HostNameCache.TryGetValue(host, out cached)) return cached;
            }
            if (timeoutMs <= 0) return "";
            string name = "";
            try
            {
                IAsyncResult ar = Dns.BeginGetHostEntry(ip, null, null);
                int wait = Math.Max(100, Math.Min(timeoutMs, 1200));
                if (ar.AsyncWaitHandle.WaitOne(wait))
                {
                    IPHostEntry he = Dns.EndGetHostEntry(ar);
                    if (he != null && !string.IsNullOrEmpty(he.HostName) &&
                        !string.Equals(he.HostName, host, StringComparison.OrdinalIgnoreCase))
                        name = he.HostName;
                }
            }
            catch { }
            lock (HostNameCache) { HostNameCache[host] = name; }
            return name;
        }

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
        /// <summary>写一个 PowerShell 混合修复脚本：本地 .msu 优先离线安装，没有才回退 Windows Update 在线安装。</summary>
        public static string Build(string targetHost, string iisVersion, string aspNetVersion)
        {
            var sb = new StringBuilder();
            sb.AppendLine("# IISHotFixer / CVE-2026-142748 目标侧修复脚本（混合模式：本地包优先，没有才联网）");
            sb.AppendLine("# 目标：" + targetHost + "  IIS " + (string.IsNullOrEmpty(iisVersion) ? "?" : iisVersion)
                          + "  ASP.NET " + (string.IsNullOrEmpty(aspNetVersion) ? "?" : aspNetVersion));
            sb.AppendLine("# 用法：在目标机以管理员 PowerShell 执行；远程可用 WinRM：");
            sb.AppendLine("#   Invoke-Command -ComputerName " + targetHost + " -FilePath .\\Repair-IISHotFixer.ps1");
            sb.AppendLine("# 本地补丁：把 .msu 放到脚本同目录或 .\\patches\\ 下，文件名带 KB 号（如 windows10.0-kb5137299-x64_xxx.msu）");
            sb.AppendLine("#          脚本会先验签（Authenticode 有效才装）再离线安装；找不到可用本地包时自动回退 Windows Update 联网安装。");
            sb.AppendLine("# 判定口径：看 System.Web.dll 文件版本（3.5 看 v2.0.50727，4.x 看 v4.0.30319），不看注册表 Version。");
            sb.AppendLine("$ErrorActionPreference = 'Stop'");
            sb.AppendLine("$baseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }");
            sb.AppendLine("");
            sb.AppendLine("# ---- 1. OS 画像 ----");
            sb.AppendLine("$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'");
            sb.AppendLine("$prod = [string]$cv.ProductName");
            sb.AppendLine("$dv = [string]$cv.DisplayVersion");
            sb.AppendLine("$build = [int]$cv.CurrentBuildNumber");
            sb.AppendLine("$profile = 'unknown'");
            sb.AppendLine("if ($prod -match 'Server') {");
            sb.AppendLine("  if ($build -ge 26100) { $profile = 'w11_2425' }");
            sb.AppendLine("  elseif ($build -ge 20348) { $profile = 'srv2022' }");
            sb.AppendLine("  elseif ($build -ge 17763) { $profile = '2019' }");
            sb.AppendLine("  elseif ($build -ge 14393) { $profile = '2016' }");
            sb.AppendLine("} elseif ($dv -match '26H2') { $profile = '26h2' }");
            sb.AppendLine("elseif ($dv -match '26H1') { $profile = '26h1' }");
            sb.AppendLine("elseif ($dv -match '25H2|24H2') { $profile = 'w11_2425' }");
            sb.AppendLine("elseif (($dv -match '23H2|22H2|21H2') -and $build -ge 22000) { $profile = 'w11_old' }");
            sb.AppendLine("elseif ($dv -match '22H2|21H2') { $profile = 'w10_2122' }");
            sb.AppendLine("elseif ($dv -match '1809') { $profile = '2019' }");
            sb.AppendLine("elseif ($dv -match '1607') { $profile = '2016' }");
            sb.AppendLine("elseif ($build -ge 26300) { $profile = '26h2' }");
            sb.AppendLine("elseif ($build -ge 26100) { $profile = 'w11_2425' }");
            sb.AppendLine("elseif ($build -ge 22621) { $profile = 'w11_old' }");
            sb.AppendLine("elseif ($build -ge 19041) { $profile = 'w10_2122' }");
            sb.AppendLine("elseif ($build -ge 17763) { $profile = '2019' }");
            sb.AppendLine("elseif ($build -ge 14393) { $profile = '2016' }");
            sb.AppendLine("if ($profile -eq 'w11_old') { Write-Host '[!] 该 Windows 版本已停止支持，本次官方更新不提供对应补丁' -ForegroundColor Yellow; exit 1 }");
            sb.AppendLine("if ($profile -eq 'unknown') { Write-Host '[!] 无法识别操作系统版本，请在目标机运行本工具（本机检测页）做精确检测' -ForegroundColor Yellow; exit 1 }");
            sb.AppendLine("Write-Host ('[*] OS profile = ' + $profile + ' (build ' + $build + ')')");
            sb.AppendLine("");
            sb.AppendLine("# ---- 2. OS + 分支 → 精确 KB ----");
            sb.AppendLine("function Get-Kb([string]$p, [string]$branch) {");
            sb.AppendLine("  switch ($p) {");
            sb.AppendLine("    '2016' { if ($branch -eq '48') { return '5137295' } else { return '5134786' } }");
            sb.AppendLine("    '2019' { if ($branch -eq '35') { return '5137290' } else { return '5137289' } }");
            sb.AppendLine("    'w10_2122' { if ($branch -eq '481') { return '5137285' } else { return '5137288' } }");
            sb.AppendLine("    'w11_2425' { return '5137282' }");
            sb.AppendLine("    'srv2022' { if ($branch -eq '481') { return '5137284' } else { return '5137287' } }");
            sb.AppendLine("    '26h1' { if ($branch -eq '35') { return '5138063' } else { return '5137297' } }");
            sb.AppendLine("    '26h2' { return '5137299' }");
            sb.AppendLine("  }");
            sb.AppendLine("  return $null");
            sb.AppendLine("}");
            sb.AppendLine("$needed = @()");
            sb.AppendLine("# .NET 3.5（System.Web.dll；mscorwks.dll 即使打补丁后仍停在 2.0.50727.9188）");
            sb.AppendLine("$p35 = Join-Path $env:WINDIR 'Microsoft.NET\\Framework64\\v2.0.50727\\System.Web.dll'");
            sb.AppendLine("if (-not (Test-Path $p35)) { $p35 = Join-Path $env:WINDIR 'Microsoft.NET\\Framework\\v2.0.50727\\System.Web.dll' }");
            sb.AppendLine("if (Test-Path $p35) {");
            sb.AppendLine("  $v35 = [version](([System.Diagnostics.FileVersionInfo]::GetVersionInfo($p35).FileVersion -split ' ')[0])");
            sb.AppendLine("  if ($profile -eq '2016') { $th35 = [version]'2.0.50727.8990' } elseif ($profile -eq '2019') { $th35 = [version]'2.0.50727.9077' } else { $th35 = [version]'2.0.50727.9192' }");
            sb.AppendLine("  Write-Host ('[*] .NET 3.5: ' + $v35 + ' (baseline ' + $th35 + ')')");
            sb.AppendLine("  if ($v35 -lt $th35) { $needed += (Get-Kb $profile '35') }");
            sb.AppendLine("} else { Write-Host '[*] 未找到 .NET 3.5 的 System.Web.dll' }");
            sb.AppendLine("# .NET 4.x（System.Web.dll）");
            sb.AppendLine("$p4 = Join-Path $env:WINDIR 'Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll'");
            sb.AppendLine("if (-not (Test-Path $p4)) { $p4 = Join-Path $env:WINDIR 'Microsoft.NET\\Framework\\v4.0.30319\\System.Web.dll' }");
            sb.AppendLine("if (Test-Path $p4) {");
            sb.AppendLine("  $v4 = [version](([System.Diagnostics.FileVersionInfo]::GetVersionInfo($p4).FileVersion -replace ' built by:.*',''))");
            sb.AppendLine("  $rel = 0");
            sb.AppendLine("  foreach ($k in @('HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full')) {");
            sb.AppendLine("    if (Test-Path $k) { $r = (Get-ItemProperty $k -ErrorAction SilentlyContinue).Release; if ($r -gt $rel) { $rel = [int]$r } }");
            sb.AppendLine("  }");
            sb.AppendLine("  $branch = '47'");
            sb.AppendLine("  if ($v4.Major -ge 4 -and $v4.Minor -ge 8) {");
            sb.AppendLine("    if ($rel -ge 533320 -or $v4.Build -ge 9000) { $branch = '481' } else { $branch = '48' }");
            sb.AppendLine("  }");
            sb.AppendLine("  if ($branch -eq '481') { if ($profile -eq '26h2') { $th4 = [version]'4.8.10011.0' } else { $th4 = [version]'4.8.9366.0' } } elseif ($branch -eq '48') { $th4 = [version]'4.8.4813.0' } else { $th4 = [version]'4.7.4152.0' }");
            sb.AppendLine("  Write-Host ('[*] .NET 4.x (' + $branch + '): ' + $v4 + ' (baseline ' + $th4 + ')')");
            sb.AppendLine("  if ($v4 -lt $th4) { $needed += (Get-Kb $profile $branch) }");
            sb.AppendLine("} else { Write-Host '[*] 未找到 System.Web.dll，可能未安装 .NET Framework 4.x' }");
            sb.AppendLine("$needed = @($needed | Where-Object { $_ } | Select-Object -Unique)");
            sb.AppendLine("if ($needed.Count -eq 0) { Write-Host '[+] 已不低于修复基线，无需打补丁' -ForegroundColor Green; exit 0 }");
            sb.AppendLine("Write-Host ('[*] 需要的补丁 KB: ' + ($needed -join ', '))");
            sb.AppendLine("");
            sb.AppendLine("# ---- 3. 本地包优先 → 联网回退 ----");
            sb.AppendLine("$anyFail = $false");
            sb.AppendLine("foreach ($kb in $needed) {");
            sb.AppendLine("  $done = $false");
            sb.AppendLine("  $cands = @()");
            sb.AppendLine("  foreach ($d in @($baseDir, (Join-Path $baseDir 'patches'))) {");
            sb.AppendLine("    if (Test-Path $d) { $cands += Get-ChildItem -Path $d -Filter ('*' + $kb + '*.msu') -File -ErrorAction SilentlyContinue }");
            sb.AppendLine("  }");
            sb.AppendLine("  foreach ($f in $cands) {");
            sb.AppendLine("    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName");
            sb.AppendLine("    if ($sig.Status -ne 'Valid') { Write-Host ('[!] 本地包签名无效，跳过: ' + $f.FullName) -ForegroundColor Yellow; continue }");
            sb.AppendLine("    Write-Host ('[*] 离线安装 KB' + $kb + ': ' + $f.FullName)");
            sb.AppendLine("    $p = Start-Process wusa.exe -ArgumentList ('\"' + $f.FullName + '\" /quiet /norestart') -Wait -PassThru");
            sb.AppendLine("    if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010) { Write-Host ('[+] KB' + $kb + ' 安装成功，需重启生效') -ForegroundColor Green; $done = $true; break }");
            sb.AppendLine("    if ($p.ExitCode -eq 2359302) { Write-Host ('[+] KB' + $kb + ' 已安装') -ForegroundColor Green; $done = $true; break }");
            sb.AppendLine("    Write-Host ('[!] 本地包安装失败 exit=' + $p.ExitCode + '，将尝试联网安装') -ForegroundColor Yellow");
            sb.AppendLine("  }");
            sb.AppendLine("  if ($done) { continue }");
            sb.AppendLine("  Write-Host ('[*] 无可用本地包，联网安装 KB' + $kb + ' ...')");
            sb.AppendLine("  $p = Start-Process wusa.exe -ArgumentList ('/install /quiet /norestart /kb:' + $kb) -Wait -PassThru");
            sb.AppendLine("  if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010) { Write-Host ('[+] KB' + $kb + ' 安装成功，需重启生效') -ForegroundColor Green }");
            sb.AppendLine("  elseif ($p.ExitCode -eq 2359302) { Write-Host ('[+] KB' + $kb + ' 已安装') -ForegroundColor Green }");
            sb.AppendLine("  else { Write-Host ('[!] KB' + $kb + ' 安装失败 exit=' + $p.ExitCode) -ForegroundColor Yellow; $anyFail = $true }");
            sb.AppendLine("}");
            sb.AppendLine("if ($anyFail) { Write-Host '[!] 有补丁未装上，可在目标机运行本工具（本机检测页）做精确检测' -ForegroundColor Yellow; exit 1 }");
            sb.AppendLine("Write-Host '[+] 修复完成，重启后生效' -ForegroundColor Green");
            sb.AppendLine("exit 0");
            return sb.ToString();
        }
    }

    /// <summary>远程目标的候选补丁（KB + 官方链接）。</summary>
    public sealed class TargetPatchOption
    {
        public string KbNumber { get; set; }
        public string BranchText { get; set; }
        public string OsText { get; set; }
        public string OfficialPageUrl { get; set; }
        public string CatalogSearchUrl { get; set; }
        public string SuggestedFileName { get; set; }
    }

    /// <summary>
    /// 远程目标的修复方案：远程只能看到 IIS / ASP.NET 版本头，读不到目标机的 OS 版本和
    /// System.Web.dll 文件版本，因此按探测到的 .NET 分支列出所有候选 KB + 微软官方链接，
    /// 精确 KB 需在目标机用本机检测或修复脚本确认。
    /// </summary>
    public static class RemoteFixPlanner
    {
        public static List<FrameworkBranch> BranchesFor(RemoteResult r)
        {
            var list = new List<FrameworkBranch>();
            string av = (r == null || r.AspNetVersion == null) ? "" : r.AspNetVersion;
            if (av.IndexOf("2.0", StringComparison.OrdinalIgnoreCase) >= 0) list.Add(FrameworkBranch.Net35);
            if (av.IndexOf("4.", StringComparison.OrdinalIgnoreCase) >= 0)
                list.AddRange(new[] { FrameworkBranch.Net462, FrameworkBranch.Net47, FrameworkBranch.Net471,
                                      FrameworkBranch.Net472, FrameworkBranch.Net48, FrameworkBranch.Net481 });
            if (list.Count == 0)
                list.AddRange((FrameworkBranch[])Enum.GetValues(typeof(FrameworkBranch)));
            return list;
        }

        /// <summary>按探测到的分支返回去重后的候选补丁列表；目标没有可用信息时返回空。</summary>
        public static List<TargetPatchOption> Candidates(RemoteResult r)
        {
            var opts = new List<TargetPatchOption>();
            if (r == null || !r.TcpOpen) return opts;
            if (string.IsNullOrEmpty(r.IisVersion) && string.IsNullOrEmpty(r.AspNetVersion) && !r.IsIis && !r.AspNetHandling) return opts;

            var byKb = new Dictionary<string, TargetPatchOption>();
            foreach (OsProfile p in (OsProfile[])Enum.GetValues(typeof(OsProfile)))
            {
                if (p == OsProfile.Unknown || PatchCatalog.IsOutOfSupport(p)) continue;
                foreach (FrameworkBranch b in BranchesFor(r))
                {
                    PatchPlan plan = PatchCatalog.BuildPlan(p, b, null);
                    if (plan == null || string.IsNullOrEmpty(plan.KbNumber)) continue;
                    TargetPatchOption o;
                    if (!byKb.TryGetValue(plan.KbNumber, out o))
                    {
                        o = new TargetPatchOption
                        {
                            KbNumber = plan.KbNumber,
                            BranchText = "",
                            OsText = "",
                            OfficialPageUrl = plan.OfficialPageUrl,
                            CatalogSearchUrl = plan.CatalogSearchUrl,
                            SuggestedFileName = plan.SuggestedFileName
                        };
                        byKb[plan.KbNumber] = o;
                        opts.Add(o);
                    }
                    string br = (b == FrameworkBranch.Net35) ? "3.5" : (b == FrameworkBranch.Net481) ? "4.8.1" : (b == FrameworkBranch.Net48) ? "4.8" : "4.6.2-4.7.2";
                    var bl = new List<string>((o.BranchText ?? "").Split(new[] { '/' }, StringSplitOptions.RemoveEmptyEntries));
                    if (!bl.Contains(br)) bl.Add(br);
                    o.BranchText = string.Join("/", bl.ToArray());
                    string osName = OsDetector.ProfileName(p);
                    var ol = new List<string>((o.OsText ?? "").Split(new[] { '、' }, StringSplitOptions.RemoveEmptyEntries));
                    if (!ol.Contains(osName)) ol.Add(osName);
                    o.OsText = string.Join("、", ol.ToArray());
                }
            }
            return opts;
        }
    }
}
