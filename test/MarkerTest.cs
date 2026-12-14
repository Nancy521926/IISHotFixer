using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using DotNet.NemesIIS.Hot.Fix.Remote;

namespace NemesMarkerTest
{
    internal static class Program
    {
        private static readonly List<string> Seen = new List<string>();
        private static bool _withMarker;

        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;

            // ---- 0. 纯字符串层：URL 形态 ----
            string sample = NemesPayload.Build(Carriers.All[0].Path, NemesPayload.MarkerLines, "x", 7);
            Console.WriteLine("[URL] len=" + sample.Length + "  (limit 640 → " + (sample.Length <= 640 ? "OK" : "超出") + ")");
            Console.WriteLine("[URL] head=" + sample.Substring(0, Math.Min(120, sample.Length)));
            int carrierAt = sample.IndexOf("Windows/WinSxS", StringComparison.Ordinal);
            Console.WriteLine("[URL] carrierAt=" + carrierAt + " tail=" + (carrierAt >= 0 ? sample.Substring(carrierAt, Math.Min(70, sample.Length - carrierAt)) : "缺失"));
            string tailPart = sample.Substring(sample.LastIndexOf('?'));
            Console.WriteLine("[URL] query=" + tailPart + "  (尾部 z%05d%05d 应每次不同)");
            string sample2 = NemesPayload.Build(Carriers.All[0].Path, NemesPayload.MarkerLines, "x", 7);
            Console.WriteLine("[URL] unique=" + (sample != sample2) + "（必须 True，否则命中 ASP.NET 编译缓存）");
            // 与 Python 原实现（core_source.py NemesIIS.build）逐字节对比用：tail 归一化
            string norm = System.Text.RegularExpressions.Regex.Replace(sample, @"z\d{10}", "zNNNNNNNNNN");
            File.WriteAllText(@"E:\work\nemes\reverse\cs_build.txt", norm, new UTF8Encoding(false));
            Console.WriteLine("[NORM] 已写 cs_build.txt（" + norm.Length + " 字符）");
            Console.WriteLine("[载体表] 共 " + Carriers.All.Length + " 条；排序前3：" + Carriers.Ordered(null)[0].Label
                              + " / " + Carriers.Ordered(null)[1].Label + " / " + Carriers.Ordered(null)[2].Label);

            // ---- 1. 假服务：200 但无 marker → 未命中 ----
            int port = 18081;
            Thread srv = StartFakeServer(port);
            var spec = new TargetSpec { Raw = "127.0.0.1", Host = "127.0.0.1", Port = port, Https = false };
            var o1 = NemesMarker.Verify(spec, 3000, 0, null, 30000);
            Console.WriteLine("[case1 无 marker] verified=" + o1.Verified + " tried=" + o1.Tried
                              + " lastStatus=" + o1.LastStatus + " err=" + (o1.Error ?? "-")
                              + " serverSaw=" + Seen.Count);

            // ---- 2. 假服务：200 + X-Marker → 命中并用第一条载体 ----
            _withMarker = true;
            Seen.Clear();
            var o2 = NemesMarker.Verify(spec, 3000, 0, null, 30000);
            Console.WriteLine("[case2 有 marker] verified=" + o2.Verified + " tried=" + o2.Tried
                              + " carrier=" + (o2.Carrier ?? "-") + " label=" + (o2.CarrierLabel ?? "-"));

            Console.WriteLine("[server 收到的首行样例] " + (Seen.Count > 0 ? Seen[0] : "无"));

            // ---- 3. 目标级联动：本地 http 服务 + deep 探测 ----
            var spec2 = new TargetSpec { Raw = "127.0.0.1", Host = "127.0.0.1", Port = port, Https = false };
            RemoteScanner.MarkerBudgetMs = 8000;
            var r = RemoteScanner.Probe(spec2, 3000, true);
            Console.WriteLine("[Probe deep] tcp=" + r.TcpOpen + " status=" + r.StatusCode
                              + " server=" + (r.Server ?? "-") + " verdict=" + r.Verdict + " verified=" + r.Verified
                              + " tried=" + r.TriedCarriers + " note=" + (r.Note ?? "-"));
            srv.Abort();
            Console.WriteLine("[OK] marker 链路测试完成");
        }

        private static Thread StartFakeServer(int port)
        {
            var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            var th = new Thread(delegate ()
            {
                while (true)
                {
                    TcpClient c;
                    try { c = listener.AcceptTcpClient(); }
                    catch { return; }
                    try
                    {
                        using (c)
                        {
                            c.ReceiveTimeout = 2000;
                            Stream s = c.GetStream();
                            var buf = new byte[65536];
                            int total = 0;
                            var ms = new MemoryStream();
                            while (total < 32768)
                            {
                                int n;
                                try { n = s.Read(buf, 0, buf.Length); } catch { break; }
                                if (n <= 0) break;
                                ms.Write(buf, 0, n);
                                total += n;
                                string sofar = Encoding.GetEncoding("ISO-8859-1").GetString(ms.ToArray());
                                if (sofar.IndexOf("\r\n\r\n", StringComparison.Ordinal) >= 0) break;
                            }
                            string req = Encoding.GetEncoding("ISO-8859-1").GetString(ms.ToArray());
                            string first = req.Split(new[] { "\r\n" }, StringSplitOptions.None)[0];
                            lock (Seen) Seen.Add(first);
                            string head = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/html\r\nServer: Microsoft-IIS/10.0\r\nX-Powered-By: ASP.NET\r\nConnection: close\r\n";
                            if (_withMarker) head += "X-Marker: hackedhacked\r\n";
                            byte[] resp = Encoding.ASCII.GetBytes(head + "\r\nhi");
                            try { s.Write(resp, 0, resp.Length); s.Flush(); } catch { }
                        }
                    }
                    catch { }
                }
            });
            th.IsBackground = true;
            th.Start();
            return th;
        }
    }
}
