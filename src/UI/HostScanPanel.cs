using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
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
        private NumericUpDown _numWorkers;
        private NumericUpDown _numTimeout;
        private Button _btnScan, _btnStop, _btnExport, _btnLocalScan, _btnLocalFix, _btnGenScript, _btnCopyTarget;
        private Label _lblStatus;

        private List<TargetSpec> _targets = new List<TargetSpec>();
        private List<RemoteResult> _results = new List<RemoteResult>();
        private Thread _worker;
        private volatile bool _stopRequested;
        private int _done, _total;
        private ScanSnapshot _localSnapshot;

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
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 150));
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

            var opts = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
            _chkDeep = new CheckBox { Text = "深度", Checked = true, AutoSize = true };
            _chkHttps = new CheckBox { Text = "含443", AutoSize = true };
            opts.Controls.Add(_chkDeep); opts.Controls.Add(_chkHttps);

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
            right.Controls.Add(new Label { Text = "日志", AutoSize = true, Font = new Font(Font, FontStyle.Bold) }, 0, 4);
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

        /// <summary>解析“端口”输入框：逗号/空格/分号分隔，范围 1-65535，去重保序。</summary>
        private static int[] ParsePortList(string text, List<string> warnings)
        {
            var result = new List<int>();
            if (string.IsNullOrEmpty(text)) return result.ToArray();
            foreach (string part in text.Split(new[] { ',', '，', ' ', ';', '；', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int p;
                if (int.TryParse(part.Trim(), out p) && p >= 1 && p <= 65535)
                {
                    if (!result.Contains(p)) result.Add(p);
                }
                else if (warnings != null)
                {
                    warnings.Add("忽略无效端口：" + part.Trim());
                }
            }
            return result.ToArray();
        }

        // ------------------------------------------------------------------ 扫描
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
            _targets = TargetParser.Parse(_txtTargets.Text, ports, _chkHttps.Checked, warnings);
            foreach (string w in warnings) AppendLog(w, LogLevel.Warning);

            _grid.Rows.Clear();
            _results = new List<RemoteResult>();
            if (_targets.Count == 0) { AppendLog("没有可扫描的目标。", LogLevel.Warning); return; }
            if (_targets.Count > 20000) { AppendLog("目标过多（>" + _targets.Count + "），请缩小范围。", LogLevel.Error); return; }

            for (int i = 0; i < _targets.Count; i++)
            {
                var r = new RemoteResult { Target = _targets[i], Verdict = "等待", Note = "" };
                _results.Add(r);
                int idx = _grid.Rows.Add(r.Target.Url, r.Target.Port.ToString(), "等待", "", "", "", "", "", "", "", "");
                _grid.Rows[idx].Tag = i;
            }

            _done = 0; _total = _targets.Count; _stopRequested = false;
            _btnScan.Enabled = false; _btnStop.Enabled = true;
            _lblStatus.Text = "扫描中 0/" + _total;
            AppendLog("开始检测 " + _total + " 个目标，并发 " + (int)_numWorkers.Value + "，超时 " + (int)_numTimeout.Value + "ms。", LogLevel.Info);

            int workers = (int)_numWorkers.Value;
            int timeout = (int)_numTimeout.Value;
            bool deep = _chkDeep.Checked;

            _worker = new Thread(delegate ()
            {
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
                            try { res = RemoteScanner.Probe(_targets[i], timeout, deep); }
                            catch (Exception ex) { res = new RemoteResult { Target = _targets[i], Verdict = "异常", Note = ex.Message }; }
                            _results[i] = res;
                            UpdateRow(i, res);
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

        private bool IsHit(RemoteResult r)
        {
            return r != null && (r.Verified || (r.Verdict != null && r.Verdict.StartsWith("疑似受影响")));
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
                    DataGridViewRow row = _grid.Rows[index];
                    row.Cells[2].Value = r.TcpOpen ? (r.StatusCode > 0 ? r.StatusCode.ToString() : "开放") : "不可达";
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
                    if (_grid.SelectedRows.Count > 0 && _grid.SelectedRows[0] == row) ShowTargetPlans();

                    if (r.Verified) { row.DefaultCellStyle.BackColor = Color.FromArgb(255, 226, 226); row.Cells[6].Style.Font = new Font(Font, FontStyle.Bold); }
                    else if (IsHit(r)) { row.DefaultCellStyle.BackColor = Color.FromArgb(226, 255, 226); }
                    else if (!r.TcpOpen) { row.DefaultCellStyle.ForeColor = Color.Gray; }

                    _lblStatus.Text = "扫描中 " + done + "/" + _total;
                    if (done % 32 == 0 || done == _total) AppendLog("进度 " + done + "/" + _total, LogLevel.Info);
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
            string line = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + message + Environment.NewLine;
            if (_txtLog.TextLength > 120000) _txtLog.Text = "";
            _txtLog.AppendText(line);
        }

        private void Log(string message, LogLevel level)
        {
            if (!IsHandleCreated) return;
            try { BeginInvoke((Action)delegate { AppendLog(message, level); }); }
            catch { }
        }
    }
}
