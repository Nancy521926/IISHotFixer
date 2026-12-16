using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using IISHotFixer.Core;
using IISHotFixer.Remote;

namespace IISHotFixer.UI
{
    /// <summary>
    /// 主机检测 + 一键修复合并面板：
    ///  左：目标 IP / CIDR / URL 批量探测（IIS / ASP.NET / 漏洞前置条件）
    ///  右：本机状态（.NET Framework 精确判定）+ 本机一键修复 + 目标侧修复脚本生成
    /// </summary>
    public sealed class HostScanPanel : UserControl
    {
        private TextBox _txtTargets;
        private TextBox _txtPorts;
        private TextBox _txtLocal;
        private TextBox _txtTargetPlans;
        private TextBox _txtLog;
        private DataGridView _grid;
        private CheckBox _chkDeep;
        private CheckBox _chkHttps;
        private CheckBox _chkAutoPorts;

        /// <summary>自动端口扫描使用的常见端口（Web / IIS / 数据库 / 远程管理 / 中间件等，含 8000-8100 等常见 Web 段）。</summary>
        private static readonly int[] AutoWebPorts = BuildAutoPorts();

        private static int[] BuildAutoPorts()
        {
            var ports = new List<int>();
            var seen = new HashSet<int>();
            int[] basePorts = new[]
            {
                21, 22, 23, 25, 53, 69, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100,
                110, 111, 119, 123, 135, 137, 138, 139, 143, 161, 179, 389, 443, 445, 464, 465, 500, 514, 515, 554, 587, 593,
                623, 631, 636, 873, 902, 989, 990, 993, 995, 1080, 1194, 1198, 1433, 1434, 1521, 1723, 1883, 1900, 2049, 2181,
                2375, 2376, 3000, 3001, 3030, 3128, 3260, 3261, 3268, 3269, 3306, 3389, 3690, 4000, 4040, 4505, 4506,
                5000, 5001, 5005, 5432, 5601, 5672, 5900, 5984, 5985, 5986, 6379, 6443, 6667, 7000, 7001, 7002, 7070, 7071, 7474,
                7777, 7778, 8172, 8180, 8200, 8300, 8400, 8443, 8500, 8530, 8531, 8800, 8888, 8889, 9000, 9001, 9042, 9080, 9090,
                9091, 9092, 9200, 9300, 9418, 11211, 15672, 18080, 27017, 27018, 27019, 47001
            };
            foreach (int p in basePorts) if (seen.Add(p)) ports.Add(p);
            for (int p = 5900; p <= 5905; p++) if (seen.Add(p)) ports.Add(p);
            for (int p = 8000; p <= 8100; p++) if (seen.Add(p)) ports.Add(p);
            for (int p = 10000; p <= 10010; p++) if (seen.Add(p)) ports.Add(p);
            ports.Sort();
            return ports.ToArray();
        }
        private NumericUpDown _numWorkers;
        private NumericUpDown _numTimeout;
        private Button _btnScan, _btnStop, _btnExport, _btnLocalScan, _btnLocalFix, _btnGenScript, _btnCopyTarget;
        private Label _lblStatus;

        private List<TargetSpec> _targets = new List<TargetSpec>();
        private List<RemoteResult> _results = new List<RemoteResult>();
        private Thread _worker;
        private volatile bool _stopRequested;
        private int _done, _total;
        private int _lastProgressLogTick;
        private ScanSnapshot _localSnapshot;
        public event Action<string> LogLineAppended;

        public HostScanPanel()
        {
            BuildUi();
            RefreshLocalInfo();
        }

        // ------------------------------------------------------------------ UI
        private void BuildUi()
        {
            Dock = DockStyle.Fill;
            Font = new Font("Microsoft YaHei UI", 9f);
            BackColor = SystemColors.Control;

            var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Padding = new Padding(8) };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 200));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 58));

            root.Controls.Add(BuildTop(), 0, 0);
            root.Controls.Add(BuildMiddle(), 0, 1);
            root.Controls.Add(BuildBottom(), 0, 2);
            Controls.Add(root);
        }

        private Control BuildTop()
        {
            var outer = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
            outer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            outer.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 178));

            var left = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
            left.RowStyles.Add(new RowStyle(SizeType.Absolute, 20));
            left.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            left.Controls.Add(new Label
            {
                Text = "目标（每行一个：IP / IP:端口 / host:端口 / http(s)://地址 / CIDR 如 10.0.0.0/24，# 注释）",
                AutoSize = true, ForeColor = Color.FromArgb(80, 80, 80), Dock = DockStyle.Fill
            }, 0, 0);

            _txtTargets = new TextBox
            {
                Multiline = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.5f),
                Text = "# 示例\r\n127.0.0.1\r\n192.168.1.0/24\r\nhttp://10.0.0.5:8080/"
            };
            left.Controls.Add(_txtTargets, 0, 1);

            var right = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(6, 0, 0, 0) };
            _btnScan = MakeButton("开始检测", 160);
            _btnScan.Click += delegate { StartScan(); };
            _btnStop = MakeButton("停止", 160);
            _btnStop.Enabled = false;
            _btnStop.Click += delegate { _stopRequested = true; AppendLog("已请求停止…", LogLevel.Warning); };
            _btnExport = MakeButton("导出结果 CSV", 160);
            _btnExport.Click += delegate { ExportCsv(); };

            var opts = new FlowLayoutPanel { AutoSize = true, WrapContents = true, MaximumSize = new Size(172, 0) };
            _chkDeep = new CheckBox { Text = "深度", Checked = true, AutoSize = true };
            _chkHttps = new CheckBox { Text = "含443", AutoSize = true };
            _chkAutoPorts = new CheckBox { Text = "自动端口扫描（≤10台全端口）", AutoSize = true };
            opts.Controls.Add(_chkDeep); opts.Controls.Add(_chkHttps); opts.Controls.Add(_chkAutoPorts);

            var opts2 = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
            opts2.Controls.Add(new Label { Text = "并发", AutoSize = true, Padding = new Padding(0, 6, 2, 0) });
            _numWorkers = new NumericUpDown { Minimum = 1, Maximum = 200, Value = 16, Width = 48 };
            opts2.Controls.Add(_numWorkers);
            opts2.Controls.Add(new Label { Text = "超时", AutoSize = true, Padding = new Padding(4, 6, 2, 0) });
            _numTimeout = new NumericUpDown { Minimum = 300, Maximum = 20000, Value = 3000, Increment = 500, Width = 62 };
            opts2.Controls.Add(_numTimeout);
            opts2.Controls.Add(new Label { Text = "ms", AutoSize = true, Padding = new Padding(1, 6, 0, 0) });

            var opts3 = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
            opts3.Controls.Add(new Label { Text = "端口", AutoSize = true, Padding = new Padding(0, 6, 2, 0) });
            _txtPorts = new TextBox { Width = 120, Text = "80,8080,443,8443" };
            opts3.Controls.Add(_txtPorts);

            right.Controls.Add(_btnScan);
            right.Controls.Add(_btnStop);
            right.Controls.Add(_btnExport);
            right.Controls.Add(opts);
            right.Controls.Add(opts2);
            right.Controls.Add(opts3);

            outer.Controls.Add(left, 0, 0);
            outer.Controls.Add(right, 1, 0);
            return outer;
        }

        private Control BuildMiddle()
        {
            var split = new SplitContainer { Dock = DockStyle.Fill, SplitterDistance = 640, Orientation = Orientation.Vertical };

            _grid = new DataGridView
            {
                Dock = DockStyle.Fill,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                ReadOnly = true,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = false,
                RowHeadersVisible = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
                BackgroundColor = Color.White
            };
            string[] cols = { "目标", "端口", "状态", "Server", "IIS", "ASP.NET", "验证", "标题", "结论", "耗时", "备注", "修复方案(KB)" };
            int[] widths = { 140, 48, 54, 120, 52, 84, 160, 120, 200, 54, 140, 150 };
            for (int i = 0; i < cols.Length; i++)
                _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = cols[i], Width = widths[i], SortMode = DataGridViewColumnSortMode.NotSortable });
            _grid.SelectionChanged += delegate { ShowTargetPlans(); };
            _grid.CellDoubleClick += delegate (object s, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex >= 0 && e.ColumnIndex == 11) ShowTargetPlanDialog();
            };

            var right = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 6, Padding = new Padding(6, 0, 0, 0) };
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, 22));
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, 96));
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, 22));
            right.RowStyles.Add(new RowStyle(SizeType.Percent, 45));
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, 22));
            right.RowStyles.Add(new RowStyle(SizeType.Percent, 55));

            right.Controls.Add(new Label { Text = "本机状态（.NET Framework 精确判定）", AutoSize = true, Font = new Font(Font, FontStyle.Bold) }, 0, 0);
            _txtLocal = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9f), BackColor = Color.White
            };
            right.Controls.Add(_txtLocal, 0, 1);
            right.Controls.Add(new Label { Text = "目标修复方案（选中结果表中一行；远程仅见 IIS/ASP.NET 版本，给候选 KB + 官方链接）", AutoSize = true, Font = new Font(Font, FontStyle.Bold) }, 0, 2);
            _txtTargetPlans = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Both, WordWrap = false,
                Font = new Font("Consolas", 8.5f), BackColor = Color.FromArgb(250, 252, 255)
            };
            right.Controls.Add(_txtTargetPlans, 0, 3);
            right.Controls.Add(new Label { Text = "日志（完整日志见「7 · 日志」页）", AutoSize = true, Font = new Font(Font, FontStyle.Bold) }, 0, 4);
            _txtLog = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9f), BackColor = Color.FromArgb(250, 250, 250)
            };
            right.Controls.Add(_txtLog, 0, 5);

            split.Panel1.Controls.Add(_grid);
            split.Panel2.Controls.Add(right);
            return split;
        }

        private Control BuildBottom()
        {
            var bar = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 5, RowCount = 1 };
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 150));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 170));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 160));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 130));

            _lblStatus = new Label { Text = "就绪", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Color.FromArgb(70, 70, 70) };

            _btnLocalScan = MakeButton("重新检测本机", 140);
            _btnLocalScan.Click += delegate { RefreshLocalInfo(); };
            _btnGenScript = MakeButton("生成目标修复脚本", 160);
            _btnGenScript.Click += delegate { GenerateScript(); };
            _btnCopyTarget = MakeButton("复制目标补丁链接", 150);
            _btnCopyTarget.Click += delegate { CopyTargetLinks(); };
            _btnLocalFix = MakeButton("一键修复本机", 120);
            _btnLocalFix.Font = new Font(Font, FontStyle.Bold);
            _btnLocalFix.Click += delegate { StartLocalFix(); };

            bar.Controls.Add(_lblStatus, 0, 0);
            bar.Controls.Add(_btnLocalScan, 1, 0);
            bar.Controls.Add(_btnGenScript, 2, 0);
            bar.Controls.Add(_btnCopyTarget, 3, 0);
            bar.Controls.Add(_btnLocalFix, 4, 0);
            return bar;
        }

        private Button MakeButton(string text, int width)
        {
            return new Button { Text = text, Width = width, Height = 28, FlatStyle = FlatStyle.System };
        }

        /// <summary>解析“端口”输入框：逗号/空格/分号分隔，支持 a-b 范围（单段最多 1024 个端口），范围 1-65535，去重保序。</summary>
        private static int[] ParsePortList(string text, List<string> warnings)
        {
            var result = new List<int>();
            if (string.IsNullOrEmpty(text)) return result.ToArray();
            foreach (string part in text.Split(new[] { ',', '，', ' ', ';', '；', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string token = part.Trim();
                int dash = token.IndexOf('-');
                if (dash > 0 && token.IndexOf('-', dash + 1) < 0)
                {
                    int from, to;
                    if (int.TryParse(token.Substring(0, dash), out from) && int.TryParse(token.Substring(dash + 1), out to)
                        && from >= 1 && to <= 65535 && from <= to)
                    {
                        if (to - from + 1 > 1024)
                        {
                            if (warnings != null) warnings.Add("端口范围过大已忽略：" + token + "（单段最多 1024 个端口）");
                            continue;
                        }
                        for (int p = from; p <= to; p++) if (!result.Contains(p)) result.Add(p);
                        continue;
                    }
                }
                int v;
                if (int.TryParse(token, out v) && v >= 1 && v <= 65535)
                {
                    if (!result.Contains(v)) result.Add(v);
                }
                else if (warnings != null)
                {
                    warnings.Add("忽略无效端口：" + token);
                }
            }
            return result.ToArray();
        }

        // ------------------------------------------------------------------ 扫描
        /// <summary>TCP 端口连通性探测：BeginConnect 后直接等待异步句柄，不依赖线程池回调，避免高并发下回调排队造成误判。</summary>
        private static bool TcpReachable(IPAddress ip, int port, int timeoutMs)
        {
            Socket s = null;
            try
            {
                s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                IAsyncResult ar = s.BeginConnect(new IPEndPoint(ip, port), null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return false;
                s.EndConnect(ar);
                return true;
            }
            catch { return false; }
            finally { if (s != null) { try { s.Close(); } catch { } } }
        }

        /// <summary>
        /// 目标含 CIDR 时先探测存活：按配置端口做短超时 TCP 探测，只保留有开放端口的主机，
        /// 并只保留实际开放的端口作为后续扫描目标；非 CIDR 目标原样保留。
        /// </summary>
        /// <summary>是否为 CIDR 目标（排除 URL 中的斜杠，只有 IP/掩码形式才算网段）。</summary>
        private static bool IsCidrRaw(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return false;
            if (raw.IndexOf("://", StringComparison.Ordinal) >= 0) return false;
            int slash = raw.IndexOf('/');
            if (slash <= 0) return false;
            IPAddress ip;
            return IPAddress.TryParse(raw.Substring(0, slash), out ip);
        }
        private static IPAddress ResolveIPv4(string host)
        {
            IPAddress parsed;
            if (IPAddress.TryParse(host, out parsed)) return parsed;
            try
            {
                foreach (IPAddress a in Dns.GetHostAddresses(host))
                    if (a.AddressFamily == AddressFamily.InterNetwork) return a;
            }
            catch { }
            return null;
        }

        private List<TargetSpec> DiscoverAliveTargets(List<TargetSpec> all, int timeoutMs, bool autoPorts, bool fullPorts, List<string> logs)
        {
            Action<string> emit = delegate (string s) { Log(s, LogLevel.Info); };
            var hostPorts = new Dictionary<string, HashSet<int>>(StringComparer.OrdinalIgnoreCase);
            var cidrLabels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (TargetSpec t in all)
            {
                bool isCidr = IsCidrRaw(t.Raw);
                if (isCidr) cidrLabels.Add(t.Raw);
                if (!isCidr && !autoPorts) continue;
                HashSet<int> ps;
                if (!hostPorts.TryGetValue(t.Host, out ps)) { ps = new HashSet<int>(); hostPorts[t.Host] = ps; }
                ps.Add(t.Port);
                if (autoPorts && !fullPorts) foreach (int p in AutoWebPorts) ps.Add(p);
            }

            var hostList = new List<string>(hostPorts.Keys);
            var hostIps = new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase);
            foreach (string h in hostList)
            {
                IPAddress ip = ResolveIPv4(h);
                if (ip == null) { emit("无法解析主机：" + h + "，已跳过端口扫描。"); continue; }
                hostIps[h] = ip;
            }
            var scanHosts = new List<string>(hostIps.Keys);
            var pairs = new List<KeyValuePair<string, int>>();
            if (autoPorts && fullPorts)
            {
                // 按端口轮转铺开，让多台主机的端口探测同时并行，而不是扫完一台再扫下一台
                for (int p = 1; p <= 65535; p++)
                    foreach (string h in scanHosts) pairs.Add(new KeyValuePair<string, int>(h, p));
            }
            else
            {
                foreach (KeyValuePair<string, HashSet<int>> kv in hostPorts)
                {
                    if (!hostIps.ContainsKey(kv.Key)) continue;
                    foreach (int p in kv.Value) pairs.Add(new KeyValuePair<string, int>(kv.Key, p));
                }
            }

            var openPorts = new Dictionary<string, HashSet<int>>(StringComparer.OrdinalIgnoreCase);
            var pingAlive = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            object gate = new object();
            int next = -1;
            int workers = fullPorts ? Math.Min(256, Math.Max(64, pairs.Count / 256)) : Math.Min(1024, Math.Max(32, pairs.Count));
            int probeTimeout = fullPorts ? Math.Min(Math.Max(timeoutMs / 15, 100), 250) : Math.Min(Math.Max(timeoutMs / 20, 80), 200);
            emit("开始端口探测：" + scanHosts.Count + " 台主机，" + pairs.Count + " 个探测任务，并发 " + workers + "，单端口超时 " + probeTimeout + "ms…");
            int probesDone = 0;
            int openCount = 0;
            var threads = new List<Thread>();
            for (int t = 0; t < workers; t++)
            {
                var th = new Thread(delegate ()
                {
                    
                    while (true)
                    {
                        int i;
                        lock (gate) { i = Interlocked.Increment(ref next); }
                        if (i >= pairs.Count || _stopRequested) return;
                        string h = pairs[i].Key;
                        int p = pairs[i].Value;
                        bool ok = TcpReachable(hostIps[h], p, probeTimeout);
                        Interlocked.Increment(ref probesDone);
                        if (ok)
                        {
                            bool isNew = false;
                            lock (gate)
                            {
                                HashSet<int> set;
                                if (!openPorts.TryGetValue(h, out set)) { set = new HashSet<int>(); openPorts[h] = set; }
                                isNew = set.Add(p);
                            }
                            if (isNew)
                            {
                                Interlocked.Increment(ref openCount);
                                emit("发现开放端口：" + h + ":" + p);
                            }
                        }
                    }
                });
                th.IsBackground = true;
                th.Start();
                threads.Add(th);
            }
            bool timerStopped = false;
            var timerGate = new object();
            System.Threading.Timer progressTimer = new System.Threading.Timer(delegate (object st)
            {
                lock (timerGate) { if (timerStopped) return; }
                int d = Thread.VolatileRead(ref probesDone);
                int oc = Thread.VolatileRead(ref openCount);
                emit("端口探测进度 " + d + "/" + pairs.Count + "，已发现 " + oc + " 个开放端口…");
            }, null, 1000, 1000);
            foreach (Thread th in threads) th.Join();
            lock (timerGate) { timerStopped = true; }
            progressTimer.Dispose();
            if (_stopRequested) { emit("端口探测已停止（已探测 " + Thread.VolatileRead(ref probesDone) + "/" + pairs.Count + "）。"); return new List<TargetSpec>(); }
            emit("端口探测完成：共 " + Thread.VolatileRead(ref probesDone) + " 个探测任务，发现 " + Thread.VolatileRead(ref openCount) + " 个开放端口。");

            if (fullPorts && !_stopRequested)
            {
                // 全端口高速扫描后再用宽松超时确认常见 HTTP/IIS 端口和端口框所列端口，避免漏检已开放的 80/8080 等
                var confirmPairs = new List<KeyValuePair<string, int>>();
                var confirmSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string h in scanHosts)
                {
                    var set = new HashSet<int>();
                    foreach (int p in AutoWebPorts) set.Add(p);
                    HashSet<int> hp;
                    if (hostPorts.TryGetValue(h, out hp)) foreach (int p in hp) set.Add(p);
                    var sortedSet = new List<int>(set);
                    sortedSet.Sort();
                    foreach (int p in sortedSet)
                        if (confirmSeen.Add(h + ":" + p)) confirmPairs.Add(new KeyValuePair<string, int>(h, p));
                }
                if (confirmPairs.Count > 0)
                {
                    int confirmTimeout = Math.Min(Math.Max(timeoutMs / 2, 500), 2000);
                    int confirmWorkers = Math.Min(64, Math.Max(8, confirmPairs.Count));
                    emit("正在确认复测常见 HTTP/IIS 端口与端口框所列端口（" + confirmPairs.Count + " 个任务，单端口超时 " + confirmTimeout + "ms）…");
                    int cnext = -1;
                    var cthreads = new List<Thread>();
                    for (int t = 0; t < confirmWorkers; t++)
                    {
                        var th = new Thread(delegate ()
                        {
                            while (true)
                            {
                                int ci;
                                lock (gate) { ci = Interlocked.Increment(ref cnext); }
                                if (ci >= confirmPairs.Count || _stopRequested) return;
                                string ch = confirmPairs[ci].Key;
                                int cp = confirmPairs[ci].Value;
                                if (TcpReachable(hostIps[ch], cp, confirmTimeout))
                                {
                                    bool isNew = false;
                                    lock (gate)
                                    {
                                        HashSet<int> cset;
                                        if (!openPorts.TryGetValue(ch, out cset)) { cset = new HashSet<int>(); openPorts[ch] = cset; }
                                        isNew = cset.Add(cp);
                                    }
                                    if (isNew) emit("确认发现开放端口：" + ch + ":" + cp);
                                }
                            }
                        });
                        th.IsBackground = true;
                        th.Start();
                        cthreads.Add(th);
                    }
                    foreach (Thread t in cthreads) t.Join();
                    if (_stopRequested) return new List<TargetSpec>();
                }
            }
            // 所有探测端口都未开放的主机用 ICMP 兜底，标出网段里还活着的机器
            var pingHosts = new List<string>();
            foreach (string h in scanHosts) if (!openPorts.ContainsKey(h)) pingHosts.Add(h);
            int nextPing = -1;
            int pingWorkers = Math.Min(64, Math.Max(1, pingHosts.Count));
            var pingThreads = new List<Thread>();
            if (pingHosts.Count > 0) emit("对 " + pingHosts.Count + " 台无开放探测端口的主机做 ICMP 存活探测…");
            for (int t = 0; t < pingWorkers; t++)
            {
                var th = new Thread(delegate ()
                {
                    while (true)
                    {
                        int i;
                        lock (gate) { i = Interlocked.Increment(ref nextPing); }
                        if (i >= pingHosts.Count || _stopRequested) return;
                        string h = pingHosts[i];
                        try
                        {
                            using (var pinger = new Ping())
                            {
                                PingReply reply = pinger.Send(hostIps[h], Math.Min(Math.Max(timeoutMs / 4, 250), 800));
                                if (reply != null && reply.Status == IPStatus.Success)
                                {
                                    lock (gate) { pingAlive.Add(h); }
                                    emit("ICMP 存活（探测端口未开放）：" + h);
                                }
                            }
                        }
                        catch { }
                    }
                });
                th.IsBackground = true;
                th.Start();
                pingThreads.Add(th);
            }
            foreach (Thread th in pingThreads) th.Join();
            if (_stopRequested) return new List<TargetSpec>();

            var result = new List<TargetSpec>();
            var added = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (TargetSpec t in all)
            {
                bool isCidr = IsCidrRaw(t.Raw);
                if (!isCidr && !autoPorts) { result.Add(t); continue; }
                HashSet<int> open;
                if (openPorts.TryGetValue(t.Host, out open) && open.Contains(t.Port))
                {
                    if (added.Add(t.Host + ":" + t.Port)) result.Add(t);
                }
            }
            if (autoPorts)
            {
                foreach (KeyValuePair<string, HashSet<int>> kv in openPorts)
                {
                    var sorted = new List<int>(kv.Value);
                    sorted.Sort();
                    foreach (int p in sorted)
                    {
                        if (!added.Add(kv.Key + ":" + p)) continue;
                        result.Add(new TargetSpec { Raw = "", Host = kv.Key, Port = p, Https = p == 443 || p == 8443 });
                    }
                }
            }
            foreach (string h in pingAlive)
            {
                if (openPorts.ContainsKey(h)) continue;
                if (!added.Add(h + ":0")) continue;
                result.Add(new TargetSpec { Raw = "", Host = h, Port = 0, Https = false });
            }

            foreach (string label in cidrLabels)
            {
                var tcpAlive = new List<string>();
                var icmpOnly = new List<string>();
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (TargetSpec t in all)
                {
                    if (!string.Equals(t.Raw, label, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!seen.Add(t.Host)) continue;
                    if (openPorts.ContainsKey(t.Host)) tcpAlive.Add(t.Host);
                    else if (pingAlive.Contains(t.Host)) icmpOnly.Add(t.Host);
                }
                tcpAlive.Sort();
                icmpOnly.Sort();
                if (tcpAlive.Count == 0 && icmpOnly.Count == 0)
                    emit("网段 " + label + "：未发现存活主机（TCP 端口探测超时约 " + probeTimeout + "ms，ICMP 亦无应答）。");
                else
                {
                    if (tcpAlive.Count > 0)
                        emit("网段 " + label + "：TCP 存活主机 " + tcpAlive.Count + " 台 — " + string.Join(", ", tcpAlive.ToArray()));
                    if (icmpOnly.Count > 0)
                        emit("网段 " + label + "：ICMP 存活但探测端口未开放 " + icmpOnly.Count + " 台 — " + string.Join(", ", icmpOnly.ToArray()));
                }
            }
            if (autoPorts)
            {
                var hostsOpen = new List<string>(openPorts.Keys);
                hostsOpen.Sort();
                int totalOpen = 0;
                foreach (string h in hostsOpen)
                {
                    var ps = new List<int>(openPorts[h]);
                    ps.Sort();
                    totalOpen += ps.Count;
                    emit("自动端口扫描：" + h + " 开放端口 — " + JoinPorts(ps));
                }
                emit((fullPorts ? "全端口扫描完成" : "自动端口扫描完成") + "：探测 " + pairs.Count + " 个主机:端口，发现 " + hostsOpen.Count + " 台主机 / " + totalOpen + " 个开放端口。");
            }
            return result;
        }

        private static string JoinPorts(List<int> ports)
        {
            if (ports.Count <= 80)
                return string.Join(", ", ports.ConvertAll(delegate (int p) { return p.ToString(); }).ToArray());
            var head = ports.GetRange(0, 80).ConvertAll(delegate (int p) { return p.ToString(); }).ToArray();
            return string.Join(", ", head) + " ...（共 " + ports.Count + " 个开放端口）";
        }

        private void StartScan()
        {
            if (_worker != null && _worker.IsAlive) return;

            var warnings = new List<string>();
            int[] ports = ParsePortList(_txtPorts.Text, warnings);
            if (ports.Length == 0) ports = _chkHttps.Checked ? new[] { 80, 443, 8080, 8443 } : new[] { 80, 8080 };
            if (_chkHttps.Checked)
            {
                var withHttps = new List<int>(ports);
                if (!withHttps.Contains(443)) withHttps.Add(443);
                if (!withHttps.Contains(8443)) withHttps.Add(8443);
                ports = withHttps.ToArray();
            }
            List<TargetSpec> parsed = TargetParser.Parse(_txtTargets.Text, ports, _chkHttps.Checked, warnings);
            foreach (string w in warnings) AppendLog(w, LogLevel.Warning);

            if (parsed.Count == 0) { AppendLog("没有可扫描的目标。", LogLevel.Warning); return; }
            if (parsed.Count > 20000) { AppendLog("目标过多（>" + parsed.Count + "），请缩小范围。", LogLevel.Error); return; }

            bool hasCidr = false;
            foreach (TargetSpec t in parsed) if (IsCidrRaw(t.Raw)) { hasCidr = true; break; }
            bool autoPorts = _chkAutoPorts.Checked;
            bool fullPorts = false;
            if (autoPorts)
            {
                var hostSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (TargetSpec t in parsed) hostSet.Add(t.Host);
                if (hostSet.Count <= 10)
                {
                    fullPorts = true;
                }
                else if (hostSet.Count <= 1024)
                {
                    AppendLog("全端口扫描一次最多 10 台主机（当前 " + hostSet.Count + " 台），本次改用常见 Web/IIS 端口自动扫描；如需全端口请拆分目标分批扫描。", LogLevel.Warning);
                }
                else
                {
                    AppendLog("自动端口扫描一次最多 1024 台主机（当前 " + hostSet.Count + " 台），已跳过自动端口扫描；请缩小网段或手动填写端口。", LogLevel.Warning);
                    autoPorts = false;
                }
            }
            bool needDiscover = hasCidr || autoPorts;

            // 保留上次扫描的命中 / IIS / ASP.NET 相关行，新扫描结果追加在后面，避免结果表一清空就丢失命中记录
            List<RemoteResult> keptRows = new List<RemoteResult>();
            if (_results != null)
                foreach (RemoteResult old in _results)
                    if (IsRelevantKept(old)) keptRows.Add(old);
            RebuildWithKept(keptRows);
            _done = 0; _total = parsed.Count; _stopRequested = false;
            _btnScan.Enabled = false; _btnStop.Enabled = true;
            _lblStatus.Text = autoPorts ? (fullPorts ? "正在全端口扫描 (1-65535)…" : "正在自动扫描端口并发现存活主机…") : (hasCidr ? "正在发现网段内存活主机…" : "扫描中 0/" + _total);
            if (autoPorts) AppendLog(fullPorts ? "已启用全端口扫描：逐个探测 1-65535 全部端口，开放端口进入指纹扫描与 marker 验证（耗时取决于主机端口响应速度，可随时停止）…" : "已启用自动端口扫描：探测常见 Web/IIS 端口与端口框所列端口，再判定存活与指纹…", LogLevel.Info);
            else if (hasCidr) AppendLog("目标含网段：先探测存活主机，再逐个扫描存活主机…", LogLevel.Info);
            else AppendLog("开始检测 " + _total + " 个目标，并发 " + (int)_numWorkers.Value + "，超时 " + (int)_numTimeout.Value + "ms。", LogLevel.Info);

            int workers = (int)_numWorkers.Value;
            int timeout = (int)_numTimeout.Value;
            bool deep = _chkDeep.Checked;
            if (autoPorts && !deep)
                AppendLog("提示：未勾选「深度」，本次只做端口与 IIS 指纹，不做 ASP.NET 可执行确认和 marker 验证，不会判定命中。需要命中请勾选「深度」再扫。", LogLevel.Warning);

            _worker = new Thread(delegate ()
            {
                int baseIndex = 0;
                List<TargetSpec> scanList = parsed;
                if (needDiscover)
                {
                    scanList = DiscoverAliveTargets(parsed, timeout, autoPorts, fullPorts, new List<string>());
                }
                if (_stopRequested)
                {
                    if (IsHandleCreated)
                        BeginInvoke((Action)delegate () { _btnScan.Enabled = true; _btnStop.Enabled = false; _lblStatus.Text = "已停止"; });
                    return;
                }
                if (scanList.Count == 0)
                {
                    if (IsHandleCreated)
                        BeginInvoke((Action)delegate ()
                        {
                            _btnScan.Enabled = true; _btnStop.Enabled = false;
                            _lblStatus.Text = "完成，未发现存活主机";
                            AppendLog("未发现可扫描的存活目标（请确认端口是否正确）。", LogLevel.Info);
                        });
                    return;
                }

                if (!IsHandleCreated) return;
                try
                {
                    Invoke((Action)delegate ()
                    {
                        _targets = scanList;
                        var newKeys = new HashSet<string>();
                        foreach (TargetSpec t in scanList) newKeys.Add(TargetKey(t));
                        List<RemoteResult> keep = new List<RemoteResult>();
                        if (_results != null)
                            foreach (RemoteResult old in _results)
                                if (!newKeys.Contains(TargetKey(old.Target))) keep.Add(old);
                        RebuildWithKept(keep);
                        baseIndex = _results.Count;
                        for (int i = 0; i < _targets.Count; i++)
                        {
                            var r = new RemoteResult { Target = _targets[i], Verdict = "等待", Note = "" };
                            _results.Add(r);
                            int idx = _grid.Rows.Add(TargetLabel(r.Target), PortLabel(r.Target), "等待", "", "", "", "", "", "", "", "");
                            _grid.Rows[idx].Tag = baseIndex + i;
                        }
                        _done = 0; _total = _targets.Count;
                        _lblStatus.Text = "扫描中 0/" + _total;
                        AppendLog("开始检测 " + _total + " 个目标，并发 " + workers + "，超时 " + timeout + "ms。", LogLevel.Info);
                    });
                }
                catch { return; }

                int next = -1;
                var threads = new List<Thread>();
                object gate = new object();
                for (int t = 0; t < Math.Min(workers, _total); t++)
                {
                    var th = new Thread(delegate ()
                    {
                        while (true)
                        {
                            int i;
                            lock (gate) { i = Interlocked.Increment(ref next); }
                            if (i >= _total || _stopRequested) return;
                            RemoteResult res;
                            if (_targets[i].Port <= 0)
                            {
                                res = new RemoteResult
                                {
                                    Target = _targets[i], TcpOpen = false,
                                    Verdict = "主机存活，无开放 HTTP 端口（无法远程验证）",
                                    Note = "IIS 可能已启用但未绑定站点；建议本机检测或把实际端口加入端口框重扫"
                                };
                            }
                            else
                            {
                                try { res = RemoteScanner.Probe(_targets[i], timeout, deep); }
                                catch (Exception ex) { res = new RemoteResult { Target = _targets[i], Verdict = "异常", Note = ex.Message }; }
                            }
                            RemoteScanner.ResolveHostName(_targets[i].Host, timeout);
                            _results[baseIndex + i] = res;
                            UpdateRow(baseIndex + i, res);
                        }
                    });
                    th.IsBackground = true;
                    th.Start();
                    threads.Add(th);
                }
                foreach (Thread th in threads) th.Join();

                if (IsHandleCreated)
                    BeginInvoke((Action)delegate
                    {
                        _btnScan.Enabled = true; _btnStop.Enabled = false;
                        int hit = 0;
                        foreach (RemoteResult r in _results) if (IsHit(r)) hit++;
                        _lblStatus.Text = "完成 " + _done + "/" + _total + "，命中 " + hit;
                        AppendLog("扫描结束，命中 " + hit + " 个疑似受影响目标。", hit > 0 ? LogLevel.Success : LogLevel.Info);
                    });
            });
            _worker.IsBackground = true;
            _worker.Start();
        }

        private static string TargetLabel(TargetSpec t)
        {
            return t.Port <= 0 ? t.Host : t.Url;
        }

        private static string PortLabel(TargetSpec t)
        {
            return t.Port <= 0 ? "-" : t.Port.ToString();
        }

        private bool IsHit(RemoteResult r)
        {
            return r != null && (r.Verified || (r.Verdict != null && r.Verdict.StartsWith("疑似受影响")));
        }

        private static bool IsRelevantKept(RemoteResult r)
        {
            if (r == null) return false;
            if (r.Verified || IsHitStatic(r)) return true;
            string v = r.Verdict ?? "";
            if (v.Contains("IIS") || v.Contains("ASP.NET")) return true;
            if (r.IsIis || r.AspNetHandling || !string.IsNullOrEmpty(r.IisVersion) || !string.IsNullOrEmpty(r.AspNetVersion)) return true;
            return false;
        }

        private static bool IsHitStatic(RemoteResult r)
        {
            return r != null && (r.Verified || (r.Verdict != null && r.Verdict.StartsWith("疑似受影响")));
        }

        private static string TargetKey(TargetSpec t)
        {
            if (t == null) return "";
            return (t.Host ?? "") + "|" + t.Port + "|" + (t.Https ? "https" : "http");
        }

        private void RebuildWithKept(List<RemoteResult> kept)
        {
            _grid.Rows.Clear();
            _results = new List<RemoteResult>();
            foreach (RemoteResult r in kept)
            {
                int idx = _results.Count;
                _results.Add(r);
                _grid.Rows.Add(TargetLabel(r.Target), PortLabel(r.Target), "", "", "", "", "", "", "", "", "");
                _grid.Rows[idx].Tag = idx;
                FillRow(idx, r);
            }
        }

        private void FillRow(int index, RemoteResult r)
        {
            if (index < 0 || index >= _grid.Rows.Count || r == null) return;
            DataGridViewRow row = _grid.Rows[index];
            row.Cells[2].Value = (r.Target != null && r.Target.Port <= 0)
                ? "存活(无开放端口)"
                : (r.TcpOpen ? (r.StatusCode > 0 ? r.StatusCode.ToString() : "开放") : "不可达");
            row.Cells[3].Value = r.Server ?? "";
            row.Cells[4].Value = r.IisVersion ?? "";
            row.Cells[5].Value = r.AspNetVersion ?? "";
            row.Cells[6].Value = r.Verified
                ? ("命中 " + (r.CarrierLabel ?? ""))
                : (r.TriedCarriers > 0 ? ("未命中（" + r.TriedCarriers + " 条）") : "");
            row.Cells[7].Value = r.Title ?? "";
            row.Cells[8].Value = r.Verdict ?? "";
            row.Cells[9].Value = r.ElapsedMs + "ms";
            row.Cells[10].Value = r.Note ?? "";
            List<TargetPatchOption> opts = RemoteFixPlanner.Candidates(r);
            if (opts.Count == 0)
            {
                row.Cells[11].Value = "";
                row.Cells[11].ToolTipText = "";
            }
            else
            {
                var kbNames = new List<string>();
                foreach (TargetPatchOption o in opts) kbNames.Add("KB" + o.KbNumber);
                string allKbs = string.Join(" ", kbNames.ToArray());
                row.Cells[11].Value = opts.Count <= 2 ? allKbs : ("KB" + opts[0].KbNumber + " 等 " + opts.Count + " 个（双击查看）");
                row.Cells[11].ToolTipText = allKbs + "\n（双击该单元格查看完整方案与下载链接）";
            }
            if (r.Verified) { row.DefaultCellStyle.BackColor = Color.FromArgb(255, 226, 226); row.Cells[6].Style.Font = new Font(Font, FontStyle.Bold); }
            else if (IsHit(r)) { row.DefaultCellStyle.BackColor = Color.FromArgb(226, 255, 226); }
            else if (!r.TcpOpen) { row.DefaultCellStyle.ForeColor = Color.Gray; }
        }

        private void UpdateRow(int index, RemoteResult r)
        {
            int done = Interlocked.Increment(ref _done);
            if (!IsHandleCreated) return;
            try
            {
                BeginInvoke((Action)delegate
                {
                    if (index >= _grid.Rows.Count) return;
                    FillRow(index, r);
                    DataGridViewRow row = _grid.Rows[index];
                    if (_grid.SelectedRows.Count > 0 && _grid.SelectedRows[0] == row) ShowTargetPlans();

                    _lblStatus.Text = "扫描中 " + done + "/" + _total;
                    int nowTick = Environment.TickCount;
                    if (done == _total || unchecked(nowTick - _lastProgressLogTick) >= 1000)
                    {
                        _lastProgressLogTick = nowTick;
                        AppendLog("进度 " + done + "/" + _total, LogLevel.Info);
                    }
                    string liveLabel = TargetLabel(r.Target);
                    if (r.Verified)
                        AppendLog("命中验证：" + liveLabel + " → " + (r.CarrierLabel ?? "") + "（" + (r.Verdict ?? "") + "）", LogLevel.Success);
                    else if (IsHit(r))
                        AppendLog(liveLabel + " → " + (r.Verdict ?? ""), LogLevel.Warning);
                    else if (r.Target != null && r.Target.Port > 0 && r.TcpOpen)
                        AppendLog(liveLabel + " → " + (r.StatusCode > 0 ? r.StatusCode + " " : "") + (r.Verdict ?? ""), LogLevel.Info);
                });
            }
            catch { }
        }

        // ------------------------------------------------------------------ 本机
        private void RefreshLocalInfo()
        {
            var sb = new StringBuilder();
            try
            {
                sb.AppendLine("主机名：" + Environment.MachineName);
                var ips = RemoteScanner.LocalIPv4();
                sb.AppendLine("本机 IPv4：" + (ips.Count == 0 ? "-" : string.Join(", ", ips.ToArray())));
                sb.AppendLine("OS：" + Environment.OSVersion.VersionString);
                sb.AppendLine("管理员：" + (PrivilegeHelper.IsAdministrator() ? "是" : "否"));

                var scan = new ScanService(new WindowsOsRegistryReader(), new WindowsNetFxRegistryReader(),
                                           new WindowsFileInspector(), new WindowsIisInspector());
                _localSnapshot = scan.Scan();

                sb.AppendLine("IIS 已安装：" + (_localSnapshot.Iis.IisInstalled ? "是" : "否")
                              + "  ASP.NET 注册：" + (_localSnapshot.Iis.AspNetRegistered ? "是" : "否"));
                if (_localSnapshot.Frameworks != null)
                {
                    foreach (FrameworkInfo f in _localSnapshot.Frameworks)
                    {
                        sb.AppendLine("· " + f.DisplayName + "  文件版本 " + (f.FileVersion ?? "不可读")
                                      + "  → " + ReportGenerator.RiskText(f.Risk));
                    }
                }
                sb.AppendLine(_localSnapshot.HasVulnerability ? "结论：本机存在受影响分支，建议一键修复。" : "结论：本机未见受影响分支。");
            }
            catch (Exception ex)
            {
                sb.AppendLine("检测失败：" + ex.Message);
            }
            _txtLocal.Text = sb.ToString();
        }

        private void StartLocalFix()
        {
            try
            {
                if (_localSnapshot == null) RefreshLocalInfo();
                if (_localSnapshot == null) return;

                List<PatchPlan> plans = FixPlanBuilder.Build(_localSnapshot);
                if (plans.Count == 0)
                {
                    MessageBox.Show("本机没有可修复的分支（未发现受影响版本，或该 OS 已停止支持、官方无补丁）。",
                        "一键修复", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                var sb = new StringBuilder();
                foreach (PatchPlan p in plans) sb.AppendLine("· " + p);
                var r = MessageBox.Show("将执行 Windows Update 检索并安装以下补丁：\r\n\r\n" + sb +
                                        "\r\n需要管理员权限，过程可能较慢。继续？",
                    "一键修复", MessageBoxButtons.OKCancel, MessageBoxIcon.Question);
                if (r != DialogResult.OK) return;

                if (!PrivilegeHelper.IsAdministrator())
                {
                    AppendLog("当前非管理员，正在尝试以管理员身份重新启动工具…", LogLevel.Warning);
                    RestartElevated();
                    return;
                }

                _btnLocalFix.Enabled = false;
                var th = new Thread(delegate ()
                {
                    foreach (PatchPlan p in plans)
                    {
                        string local = OfflinePackageStore.FindFor(p, OfflinePackageStore.DefaultDirectory);
                        if (string.IsNullOrEmpty(p.KbNumber) && string.IsNullOrEmpty(local))
                        {
                            AppendLog("跳过 " + p.DisplayName + "：无官方补丁（" + (p.Note ?? "") + "），patches 目录也没有匹配的本地包", LogLevel.Warning);
                            continue;
                        }
                        if (!string.IsNullOrEmpty(local))
                        {
                            try
                            {
                                Log("使用本地离线补丁包：" + local, LogLevel.Info);
                                var sig = new SignatureVerifier().Verify(local);
                                Log("签名校验：" + sig.Message + (sig.SignerName == null ? "" : "（" + sig.SignerName + "）"),
                                    sig.Valid ? LogLevel.Success : LogLevel.Error);
                                if (!sig.Valid) continue;
                                var inst0 = new Installer(new SystemProcessRunner()).Install(local, PackageKind.Ms, true);
                                Log(inst0.Message, inst0.Success ? LogLevel.Success : LogLevel.Error);
                                if (inst0.RestartRequired) Log("需要重启后生效。", LogLevel.Warning);
                            }
                            catch (Exception ex) { Log("本地包安装异常：" + ex.Message, LogLevel.Error); }
                            continue;
                        }
                        try
                        {
                            Log("开始处理 KB" + p.KbNumber + "（" + p.DisplayName + "）", LogLevel.Info);
                            var wua = new WuaInstaller();
                            var search = wua.Search(p.KbNumber);
                            if (!string.IsNullOrEmpty(search.Error)) Log("WUA 检索提示：" + search.Error, LogLevel.Warning);
                            Log("检索到 " + search.FoundCount + " 个更新" + (string.IsNullOrEmpty(search.FirstTitle) ? "" : "：" + search.FirstTitle), LogLevel.Info);
                            var inst = wua.Install(p.KbNumber, new DelegateProgress<string>(delegate (string m) { Log(m, LogLevel.Info); }));
                            Log(inst.Message, inst.Success ? LogLevel.Success : LogLevel.Error);
                            if (inst.RestartRequired) Log("需要重启后生效。", LogLevel.Warning);
                        }
                        catch (Exception ex)
                        {
                            Log("KB" + p.KbNumber + " 处理异常：" + ex.Message, LogLevel.Error);
                        }
                    }
                    if (IsHandleCreated) BeginInvoke((Action)delegate
                    {
                        _btnLocalFix.Enabled = true;
                        RefreshLocalInfo();
                        AppendLog("一键修复流程结束，已重新检测本机。", LogLevel.Info);
                    });
                });
                th.IsBackground = true;
                th.Start();
            }
            catch (Exception ex)
            {
                MessageBox.Show("一键修复异常：" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RestartElevated()
        {
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo(Application.ExecutablePath)
                {
                    UseShellExecute = true,
                    Verb = "runas"
                };
                System.Diagnostics.Process.Start(psi);
                Application.Exit();
            }
            catch (Exception ex)
            {
                AppendLog("提权失败：" + ex.Message, LogLevel.Error);
            }
        }

        // ------------------------------------------------------------------ 输出
        private void GenerateScript()
        {
            if (_grid.SelectedRows.Count == 0)
            {
                MessageBox.Show("请先在结果表里选中一行目标。", "生成脚本", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            int idx = (int)_grid.SelectedRows[0].Tag;
            if (idx < 0 || idx >= _results.Count) return;
            RemoteResult r = _results[idx];

            try
            {
                string script = RepairScriptBuilder.Build(r.Target.Host, r.IisVersion, r.AspNetVersion);
                string path = NextExportPath("Repair-IISHotFixer-" + r.Target.Host.Replace(':', '_') + ".ps1");
                File.WriteAllText(path, script, new UTF8Encoding(true));
                AppendLog("已生成修复脚本：" + path, LogLevel.Success);
                CopyPathQuiet(path);
                MessageBox.Show("脚本已生成到程序目录 exports：\r\n" + path + "\r\n\r\n在目标机管理员 PowerShell 执行，或：\r\n" +
                                "Invoke-Command -ComputerName " + r.Target.Host + " -FilePath '" + path + "'",
                    "完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                AppendLog("生成修复脚本失败: " + ex.Message, LogLevel.Error);
                MessageBox.Show("生成修复脚本失败: " + ex.Message, "失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private static string NextExportPath(string fileName)
        {
            string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "exports");
            Directory.CreateDirectory(dir);
            string path = Path.Combine(dir, fileName);
            if (!File.Exists(path)) return path;
            string name = Path.GetFileNameWithoutExtension(fileName);
            string ext = Path.GetExtension(fileName);
            int n = 1;
            while (File.Exists(path)) path = Path.Combine(dir, name + "-" + (n++).ToString() + ext);
            return path;
        }

        private static void CopyPathQuiet(string path)
        {
            try { Clipboard.SetText(path); } catch { }
        }

        private RemoteResult SelectedResult()
        {
            if (_grid == null || _grid.SelectedRows.Count == 0) return null;
            object tag = _grid.SelectedRows[0].Tag;
            if (tag is int && (int)tag >= 0 && (int)tag < _results.Count) return _results[(int)tag];
            return null;
        }

        private void ShowTargetPlans()
        {
            if (_txtTargetPlans == null) return;
            RemoteResult r = SelectedResult();
            _txtTargetPlans.Text = r == null ? "" : BuildTargetPlanText(r);
        }

        private static string BuildTargetPlanText(RemoteResult r)
        {
            var sb = new StringBuilder();
            sb.AppendLine("目标: " + r.Target.Url + "   IIS: " + (r.IisVersion ?? "?") + "   ASP.NET: " + (r.AspNetVersion ?? "?"));
            sb.AppendLine("判定: " + (r.Verdict ?? "?"));
            List<TargetPatchOption> opts = RemoteFixPlanner.Candidates(r);
            if (opts.Count == 0)
            {
                sb.AppendLine("没有可用于匹配补丁的 IIS/ASP.NET 指纹（目标不可达或未识别为 IIS/ASP.NET）。");
                return sb.ToString();
            }
            sb.AppendLine("远程读不到目标机 OS 版本和 System.Web.dll 文件版本，下面是按 ASP.NET 分支列出的候选补丁，精确 KB 请在目标机跑本机检测/修复脚本确认:");
            foreach (TargetPatchOption o in opts)
            {
                sb.AppendLine("· KB" + o.KbNumber + "  [" + o.BranchText + "]  " + o.OsText);
                sb.AppendLine("    " + o.OfficialPageUrl);
                sb.AppendLine("    " + o.CatalogSearchUrl);
                sb.AppendLine("    文件: " + o.SuggestedFileName);
            }
            return sb.ToString();
        }

        private void CopyTargetLinks()
        {
            RemoteResult r = SelectedResult();
            if (r == null)
            {
                MessageBox.Show("请先在结果表中选中一个目标。", "复制目标补丁链接", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            List<TargetPatchOption> opts = RemoteFixPlanner.Candidates(r);
            if (opts.Count == 0)
            {
                MessageBox.Show("该目标没有可用于匹配补丁的信息。", "复制目标补丁链接", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var sb = new StringBuilder();
            sb.AppendLine("目标: " + r.Target.Url);
            foreach (TargetPatchOption o in opts)
            {
                sb.AppendLine("KB" + o.KbNumber + "  [" + o.BranchText + "]  " + o.OsText);
                sb.AppendLine("  官方页面: " + o.OfficialPageUrl);
                sb.AppendLine("  更新目录: " + o.CatalogSearchUrl);
                sb.AppendLine("  建议文件名: " + o.SuggestedFileName);
            }
            try
            {
                Clipboard.SetText(sb.ToString());
                AppendLog("已复制目标 " + r.Target.Url + " 的候选补丁链接（" + opts.Count + " 个 KB）。", LogLevel.Success);
            }
            catch (Exception ex)
            {
                MessageBox.Show("复制失败: " + ex.Message, "复制目标补丁链接", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ShowTargetPlanDialog()
        {
            RemoteResult r = SelectedResult();
            if (r == null) return;
            var f = new Form
            {
                Text = "目标修复方案 - " + r.Target.Url,
                Width = 880, Height = 640, StartPosition = FormStartPosition.CenterParent,
                Font = Font, MinimizeBox = false, ShowInTaskbar = false
            };
            var tl = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, Padding = new Padding(8) };
            tl.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            tl.RowStyles.Add(new RowStyle(SizeType.Absolute, 44f));
            var tb = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Both, WordWrap = false,
                Font = new Font("Consolas", 9f), Text = BuildTargetPlanText(r)
            };
            var btn = new Button { Text = "复制全部补丁链接", AutoSize = true, Anchor = AnchorStyles.Right };
            btn.Click += delegate { CopyTargetLinks(); };
            tl.Controls.Add(tb, 0, 0);
            tl.Controls.Add(btn, 0, 1);
            f.Controls.Add(tl);
            f.ShowDialog(this);
        }

        private void ExportCsv()
        {
            if (_results.Count == 0) { MessageBox.Show("还没有结果。"); return; }
            var sb = new StringBuilder();
            sb.AppendLine("目标,端口,主机名,状态,Server,IIS,ASP.NET,验证,命中载体,标题,结论,耗时ms,备注,修复方案KB");
            foreach (RemoteResult r in _results)
            {
                var kbNames = new List<string>();
                foreach (TargetPatchOption o in RemoteFixPlanner.Candidates(r)) kbNames.Add("KB" + o.KbNumber);
                sb.AppendLine(string.Join(",", new string[] {
                    Q(r.Target.Url), r.Target.Port.ToString(), Q(r.HostName),
                    r.TcpOpen ? (r.StatusCode > 0 ? r.StatusCode.ToString() : "开放") : "不可达",
                    Q(r.Server), Q(r.IisVersion), Q(r.AspNetVersion),
                    r.Verified ? "已验证" : (r.TriedCarriers > 0 ? "未命中" : ""),
                    Q(r.Carrier), Q(r.Title),
                    Q(r.Verdict), r.ElapsedMs.ToString(), Q(r.Note), Q(string.Join(" ", kbNames.ToArray())) }));
            }
            try
            {
                string path = NextExportPath("nemes-scan-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".csv");
                File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
                AppendLog("已导出 " + _results.Count + " 行到 " + path, LogLevel.Success);
                CopyPathQuiet(path);
                MessageBox.Show("已导出 " + _results.Count + " 行到程序目录 exports：\r\n" + path + "\r\n\r\n路径已复制到剪贴板。", "导出成功", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                AppendLog("导出 CSV 失败: " + ex.Message, LogLevel.Error);
                MessageBox.Show("导出 CSV 失败: " + ex.Message, "导出失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private static string Q(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }

        private void AppendLog(string message, LogLevel level)
        {
            string plain = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + message;
            if (_txtLog.TextLength > 120000) _txtLog.Text = "";
            _txtLog.AppendText(plain + Environment.NewLine);
            Action<string> handler = LogLineAppended;
            if (handler != null) { try { handler(plain); } catch { } }
        }

        private void Log(string message, LogLevel level)
        {
            if (!IsHandleCreated) return;
            try { BeginInvoke((Action)delegate { AppendLog(message, level); }); }
            catch { }
        }
    }
}
