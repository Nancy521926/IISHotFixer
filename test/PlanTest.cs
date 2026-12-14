using System;
using System.Collections.Generic;
using System.Text;
using IISHotFixer.Remote;

internal static class PlanTest
{
    private static int _fail;

    private static void Check(bool cond, string name)
    {
        Console.WriteLine((cond ? "[OK] " : "[FAIL] ") + name);
        if (!cond) _fail++;
    }

    private static RemoteResult Make(string asp, string iis, bool open)
    {
        return new RemoteResult
        {
            Target = new TargetSpec { Host = "10.0.0.1", Port = 80, Https = false },
            TcpOpen = open,
            IisVersion = iis,
            AspNetVersion = asp,
            IsIis = iis != null,
            AspNetHandling = asp != null
        };
    }

    private static HashSet<string> Kbs(List<TargetPatchOption> opts)
    {
        var s = new HashSet<string>();
        foreach (var o in opts) s.Add(o.KbNumber);
        return s;
    }

    private static int Main()
    {
        Console.OutputEncoding = Encoding.UTF8;

        var r4 = Make("4.0.30319", "10.0", true);
        var c4 = RemoteFixPlanner.Candidates(r4);
        Console.WriteLine("4.x 候选 KB 数: " + c4.Count);
        foreach (var o in c4)
            Console.WriteLine("  KB" + o.KbNumber + " [" + o.BranchText + "] " + o.OsText + " | " + o.CatalogSearchUrl);
        var k4 = Kbs(c4);
        Check(c4.Count > 0, "4.x 有候选方案");
        Check(k4.Count == c4.Count, "4.x KB 去重");
        Check(k4.Contains("5137282") && k4.Contains("5137288") && k4.Contains("5137297") && k4.Contains("5137299"),
              "4.x 含 Win11/24H2/26H1/26H2 候选 KB");
        bool linksOk4 = true;
        foreach (var o in c4)
        {
            if (!o.OfficialPageUrl.StartsWith("https://support.microsoft.com/help/" + o.KbNumber)) linksOk4 = false;
            if (!o.CatalogSearchUrl.StartsWith("https://www.catalog.update.microsoft.com/Search.aspx?q=KB" + o.KbNumber)) linksOk4 = false;
            if (o.SuggestedFileName != "KB" + o.KbNumber + ".msu") linksOk4 = false;
            if (string.IsNullOrEmpty(o.BranchText) || string.IsNullOrEmpty(o.OsText)) linksOk4 = false;
        }
        Check(linksOk4, "4.x 每个候选都有官方链接/目录链接/文件名");

        var r2 = Make("2.0.50727", "10.0", true);
        var c2 = RemoteFixPlanner.Candidates(r2);
        Console.WriteLine("3.5 候选 KB 数: " + c2.Count);
        var k2 = Kbs(c2);
        Check(k2.Count > 0, "3.5 有候选方案");
        Check(k2.Contains("5134786") && k2.Contains("5138063") && k2.Contains("5137299"),
              "3.5 含 1607/26H1/26H2 候选 KB");
        Check(!k2.Contains("5137295") && !k2.Contains("5137285"), "3.5 不混入 4.8/4.8.1 专属 KB");

        var ru = Make(null, "10.0", true);
        var cu = RemoteFixPlanner.Candidates(ru);
        Check(cu.Count >= c4.Count && cu.Count >= c2.Count, "无 ASP.NET 头时按全部候选列出 (" + cu.Count + ")");

        var rClosed = Make("4.0.30319", "10.0", false);
        Check(RemoteFixPlanner.Candidates(rClosed).Count == 0, "不可达目标无方案");

        var rNoInfo = Make(null, null, true);
        Check(RemoteFixPlanner.Candidates(rNoInfo).Count == 0, "无 IIS/ASP.NET 指纹不编方案");

        Console.WriteLine(_fail == 0 ? "=== PlanTest 通过 ===" : "=== PlanTest 失败 " + _fail + " ===");
        return _fail == 0 ? 0 : 1;
    }
}
