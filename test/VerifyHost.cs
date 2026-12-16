using System;
using IISHotFixer.Remote;

static class VerifyHost
{
    static int Main(string[] args)
    {
        string host = args.Length > 0 ? args[0] : "172.26.94.233";
        int port = args.Length > 1 ? int.Parse(args[1]) : 80;
        TargetSpec spec = new TargetSpec { Raw = host, Host = host, Port = port, Https = port == 443 || port == 8443 };
        NemesMarker.Outcome o = NemesMarker.Verify(spec, 6000, 0, null, 60000);
        Console.WriteLine("verified=" + o.Verified + " carrier=" + o.Carrier + " label=" + o.CarrierLabel + " tried=" + o.Tried + " last=" + o.LastStatus + " err=" + o.Error + " budget=" + o.BudgetHit);
        return o.Verified ? 0 : 1;
    }
}
