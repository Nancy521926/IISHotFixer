using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Text;
using IISHotFixer.Remote;

internal static class Diag
{
    private static void Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        string host = args.Length > 0 ? args[0] : "172.26.94.233";
        int port = args.Length > 1 ? int.Parse(args[1]) : 80;
        var spec = new TargetSpec { Raw = host, Host = host, Port = port, Https = false };
        int counter = 0;
        foreach (CarrierEntry c in Carriers.Ordered(null))
        {
            counter++;
            string path = NemesPayload.Build(c.Path, NemesPayload.MarkerLines, "x", counter);
            int status = 0; string marker = ""; string server = ""; string bodyTip = "";
            try
            {
                using (var client = new TcpClient())
                {
                    IAsyncResult ar = client.BeginConnect(host, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(4000)) { Console.WriteLine(c.Label + " TIMEOUT"); continue; }
                    client.EndConnect(ar);
                    client.ReceiveTimeout = 4000; client.SendTimeout = 4000;
                    using (Stream s = client.GetStream())
                    {
                        string req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
                        byte[] b = Encoding.GetEncoding("ISO-8859-1").GetBytes(req);
                        s.Write(b, 0, b.Length); s.Flush();
                        var ms = new MemoryStream(); byte[] tmp = new byte[8192]; int total = 0; int n;
                        while (total < 65536 && (n = s.Read(tmp, 0, tmp.Length)) > 0) { ms.Write(tmp, 0, n); total += n; }
                        string text = Encoding.GetEncoding("ISO-8859-1").GetString(ms.ToArray());
                        int he = text.IndexOf("\r\n\r\n"); string head = he > 0 ? text.Substring(0, he) : text;
                        string[] lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
                        string[] p = lines[0].Split(' ');
                        if (p.Length >= 2) int.TryParse(p[1], out status);
                        foreach (string l in lines) { if (l.StartsWith("X-Marker:", StringComparison.OrdinalIgnoreCase)) marker = l; if (l.StartsWith("Server:", StringComparison.OrdinalIgnoreCase)) server = l; }
                        byte[] all = ms.ToArray();
                        string bodyText = Encoding.UTF8.GetString(all, Math.Min(all.Length, he + 4), Math.Max(0, all.Length - he - 4));
                        bodyTip = he > 0 ? bodyText.Replace("\r", "").Replace("\n", " ") : "";
                        if (bodyText.IndexOf("分析器") >= 0) bodyTip = bodyText.Replace("\r", " ").Replace("\n", " ");
                    }
                }
            }
            catch (Exception ex) { bodyTip = "ERR " + ex.Message; }
            Console.WriteLine((marker != "" ? "[HIT] " : "[miss] ") + c.Label + " [" + c.Arch + "] status=" + status + (marker != "" ? " " + marker : "") + (status != 200 ? " body=" + bodyTip : ""));
        }
    }
}
