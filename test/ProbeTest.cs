using System;
using System.Collections.Generic;
using DotNet.NemesIIS.Hot.Fix.Core;
using DotNet.NemesIIS.Hot.Fix.Remote;

internal static class ProbeTest
{
    private static void Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;

        // 1) 本机 .NET Framework 精确判定（一键修复的判据链路）
        try
        {
            var scan = new ScanService(new WindowsOsRegistryReader(), new WindowsNetFxRegistryReader(),
                                       new WindowsFileInspector(), new WindowsIisInspector());
            ScanSnapshot s = scan.Scan();
            Console.WriteLine("[LOCAL] " + s.Os);
            Console.WriteLine("[LOCAL] IIS=" + s.Iis.IisInstalled + " ASP.NET=" + s.Iis.AspNetRegistered);
            foreach (FrameworkInfo f in s.Frameworks)
                Console.WriteLine("[LOCAL] " + f.DisplayName + " file=" + f.FileVersion + " -> " + ReportGenerator.RiskText(f.Risk));
            Console.WriteLine("[LOCAL] vulnerable=" + s.HasVulnerability);
            List<PatchPlan> plans = FixPlanBuilder.Build(s);
            foreach (PatchPlan p in plans) Console.WriteLine("[PLAN ] " + p + "  kind=" + p.PackageKind);
        }
        catch (Exception ex) { Console.WriteLine("[LOCAL] ERR " + ex.Message); }

        // 2) 远程探测（TCP + HTTP 指纹 + .aspx 处理判定）
        if (args.Length > 0)
        {
            foreach (string t in args)
            {
                TargetSpec spec;
                if (t.IndexOf("://", StringComparison.Ordinal) > 0)
                {
                    var u = new Uri(t);
                    spec = new TargetSpec { Raw = t, Host = u.Host, Port = u.Port, Https = u.Scheme == "https" };
                }
                else
                {
                    int c = t.LastIndexOf(':');
                    spec = c > 0
                        ? new TargetSpec { Raw = t, Host = t.Substring(0, c), Port = int.Parse(t.Substring(c + 1)) }
                        : new TargetSpec { Raw = t, Host = t, Port = 80 };
                }
                RemoteResult r = RemoteScanner.Probe(spec, 4000, true);
                Console.WriteLine("[REMOTE] " + r.Target.Url + " tcp=" + r.TcpOpen + " status=" + r.StatusCode
                                  + " server=" + r.Server + " iis=" + r.IisVersion + " asp=" + r.AspNetVersion
                                  + " aspHandling=" + r.AspNetHandling + " title=" + r.Title);
                Console.WriteLine("[REMOTE] verdict=" + r.Verdict + " note=" + r.Note + " " + r.ElapsedMs + "ms os~" + RemoteScanner.GuessOsByIis(r.IisVersion));
            }
        }

        // 3) CIDR 解析
        var warn = new List<string>();
        List<TargetSpec> specs = TargetParser.Parse("127.0.0.1\n192.168.0.0/30\nhttp://10.1.2.3:8080/\nhost:8443", new[] { 80, 8080 }, false, warn);
        Console.WriteLine("[PARSE] " + specs.Count + " targets: ");
        foreach (TargetSpec sp in specs) Console.Write(sp.Url + "  ");
        Console.WriteLine();
        foreach (string w in warn) Console.WriteLine("[PARSE] warn " + w);

        Console.WriteLine("[SCRIPT] preview:");
        Console.WriteLine(RepairScriptBuilder.Build("10.0.0.5", "10.0", "4.0.30319").Substring(0, 320));
    }
}
