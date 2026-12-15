using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows.Forms;
using IISHotFixer.Core;

namespace IISHotFixer.UI
{
    /// <summary>
    /// 主窗体：向导式界面。
    /// 步骤：欢迎 → 检测 → 结果 → 方案 → 修复 → 复验报告。
    /// 检测免提权；仅安装动作按需 UAC 提权。
    /// </summary>
    public sealed class MainForm : Form
    {
        private readonly IOsRegistryReader _osReader;
        private readonly INetFxRegistryReader _netFxReader;
        private readonly IFileInspector _files;
        private readonly IIisInspector _iis;
        private readonly IProcessRunner _runner;
        private readonly IDownloader _downloader;

        private ScanSnapshot _snapshot;
        private List<PatchPlan> _plans;
        private readonly BindingList<LogItem> _logs = new BindingList<LogItem>();

        // 控件
        private TabControl _tabs;
        private TabPage _tabWelcome, _tabScan, _tabPlan, _tabFix, _tabReport, _tabAbout, _tabHost, _tabLogs;
        private DataGridView _gridResult;
        private ListView _planList;
        private TextBox _txtLog, _txtReport, _txtOsInfo, _txtPackagePath, _txtAllLog;
        private Button _btnScan, _btnGoPlan, _btnOpenPage, _btnPickPackage, _btnFix, _btnRescan, _btnExportReport;
        private Label _lblOverall, _lblPrivilege, _lblProgress;
        private ProgressBar _progress;
        private ComboBox _cmbBranch;
        private ComboBox _cmbMode;
        private ToolStripStatusLabel _statusLabel;
        private ToolStripComboBox _cmbLanguage;
        private StatusStrip _status;
        private PatchPlan _selectedPlan;
        private readonly List<string> _logLines = new List<string>();
        private bool _rebuilding;
        private bool _fixNeedsRestart;

        public MainForm()
        {
            _osReader = new WindowsOsRegistryReader();
            _netFxReader = new WindowsNetFxRegistryReader();
            _files = new WindowsFileInspector();
            _iis = new WindowsIisInspector();
            _runner = new SystemProcessRunner();
            _downloader = new HttpDownloader();

            InitializeLayout();
            RefreshPrivilegeLabel();
            AppendLog(L.Get("ui.ready.log"), LogLevel.Info);

            // 标题栏/任务栏图标：ApplicationIcon 只设置 exe 文件图标，
            // 窗口 Icon 必须显式设置，否则显示 .NET 默认四色图标。
            SetWindowIcon();
        }

        /// <summary>从嵌入资源加载 AppIcon 作为窗口图标（单文件，无外部依赖）。</summary>
        private void SetWindowIcon()
        {
            try
            {
                var asm = typeof(MainForm).Assembly;
                using (var stream = asm.GetManifestResourceStream("IISHotFixer.UI.AppIcon.ico"))
                {
                    if (stream != null) Icon = new Icon(stream);
                }
            }
            catch (Exception)
            {
                // 图标加载失败不影响工具功能，保留系统默认图标。
            }
        }

        // ---------------- 布局 ----------------
        private void InitializeLayout()
        {
            Text = L.Get("app.title") + "  v" + GetAppVersion();
            Size = new Size(1000, 680);
            MinimumSize = new Size(880, 600);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = SystemColors.Control;

            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1, Padding = new Padding(12) };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 64));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            // 状态栏需容纳 ToolStripComboBox（默认约 25px）；28px 会把下拉框底边裁掉。
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));

            // 顶部标题区
            var header = new Panel { Dock = DockStyle.Fill, Height = 64 };
            var title = new Label
            {
                Text = L.Get("ui.header.title"),
                Font = new Font(L.FontName, 15f, FontStyle.Bold),
                Location = new Point(4, 4), AutoSize = true
            };
            var sub = new Label
            {
                Text = L.Get("ui.header.sub"),
                Font = new Font(L.FontName, 9f), ForeColor = Color.FromArgb(90, 90, 90),
                Location = new Point(4, 32), AutoSize = true
            };
            _lblPrivilege = new Label { Anchor = AnchorStyles.Top | AnchorStyles.Right, Location = new Point(700, 12), AutoSize = true, Font = new Font(L.FontName, 9f) };
            header.Controls.Add(title); header.Controls.Add(sub); header.Controls.Add(_lblPrivilege);
            root.Controls.Add(header);

            // 中部 Tab
            _tabs = new TabControl { Dock = DockStyle.Fill, Font = new Font(L.FontName, 9f) };
            _tabWelcome = BuildWelcomeTab();
            _tabHost = BuildHostTab();
            _tabScan = BuildScanTab();
            _tabPlan = BuildPlanTab();
            _tabFix = BuildFixTab();
            _tabReport = BuildReportTab();
            _tabAbout = BuildAboutTab();
            _tabLogs = BuildLogTab();
            _tabs.TabPages.Add(_tabWelcome);
            _tabs.TabPages.Add(_tabHost);
            _tabs.TabPages.Add(_tabScan);
            _tabs.TabPages.Add(_tabPlan);
            _tabs.TabPages.Add(_tabFix);
            _tabs.TabPages.Add(_tabReport);
            _tabs.TabPages.Add(_tabAbout);
            _tabs.TabPages.Add(_tabLogs);
            root.Controls.Add(_tabs);

            // 底部状态栏：左侧为状态与版本，右侧为语言切换。
            // 显式关闭 AutoSize / 尺寸手柄并固定高度，避免下拉框被底边裁切。
            _status = new StatusStrip
            {
                AutoSize = false,
                Height = 36,
                SizingGrip = false,
                Padding = new Padding(8, 5, 8, 3)
            };
            _statusLabel = new ToolStripStatusLabel(L.Get("ui.status.ready"))
            {
                Margin = new Padding(0, 0, 8, 0)
            };
            _cmbLanguage = new ToolStripComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Width = 120,
                AutoSize = false,
                Height = 24,
                Margin = new Padding(2, 0, 2, 0)
            };
            _cmbLanguage.Items.Add("中文");
            _cmbLanguage.Items.Add("English");
            _cmbLanguage.SelectedIndex = L.Language == AppLanguage.English ? 1 : 0;
            _cmbLanguage.SelectedIndexChanged += OnLanguageChanged;
            _status.Items.Add(_statusLabel);
            _status.Items.Add(new ToolStripStatusLabel(" ") { Spring = true });
            _status.Items.Add(new ToolStripStatusLabel(L.Get("about.version") + GetAppVersion()));
            _status.Items.Add(new ToolStripSeparator());
            _status.Items.Add(new ToolStripStatusLabel(L.Get("ui.language"))
            {
                Margin = new Padding(4, 0, 2, 0)
            });
            _status.Items.Add(_cmbLanguage);
            root.Controls.Add(_status);

            Controls.Add(root);
        }

        /// <summary>主机检测 / 修复合并页：目标 IP 探测 + 本机一键修复。</summary>
        private TabPage BuildHostTab()
        {
            var page = new TabPage("主机检测 / 修复");
            var hostPanel = new HostScanPanel { Dock = DockStyle.Fill };
            hostPanel.LogLineAppended += AppendGlobalLogLine;
            page.Controls.Add(hostPanel);
            return page;
        }

        private TabPage BuildWelcomeTab()
        {
            var page = new TabPage(L.Get("ui.tab.welcome"));
            var p = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(18) };
            var tb = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, BorderStyle = BorderStyle.None,
                BackColor = Color.White, Font = new Font(L.FontName, 10f),
                Text = L.Get("ui.welcome.text")
            };
            var next = new Button { Text = L.Get("ui.button.start"), Dock = DockStyle.Bottom, Height = 40, Font = new Font(L.FontName, 10f, FontStyle.Bold) };
            next.Click += (s, e) => { _tabs.SelectedTab = _tabScan; DoScan(); };
            p.Controls.Add(tb); p.Controls.Add(next);
            page.Controls.Add(p);
            return page;
        }

        private TabPage BuildScanTab()
        {
            var page = new TabPage(L.Get("ui.tab.scan"));
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1, Padding = new Padding(12) };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));

            _btnScan = new Button { Text = L.Get("ui.button.rescan"), Width = 110, Height = 32, Dock = DockStyle.Left, Font = new Font(L.FontName, 9f) };
            _btnScan.Click += (s, e) => DoScan();
            _lblOverall = new Label { Dock = DockStyle.Fill, AutoSize = false, Text = L.Get("ui.notScanned"), Font = new Font(L.FontName, 11f, FontStyle.Bold), Padding = new Padding(8, 6, 0, 0) };
            // 用两列表格布局：按钮固定在左列，结论 label 填充右列，避免 Dock.Fill 与手动 Location 冲突导致文字被按钮遮挡。
            var top = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Margin = Padding.Empty, Padding = Padding.Empty };
            top.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 122));
            top.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            top.Controls.Add(_btnScan, 0, 0);
            top.Controls.Add(_lblOverall, 1, 0);
            root.Controls.Add(top);

            _txtOsInfo = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Top, Height = 92, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9f), BackColor = Color.White };

            _gridResult = new DataGridView
            {
                Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, RowHeadersVisible = false,
                Font = new Font(L.FontName, 9f), BackgroundColor = Color.White
            };
            _gridResult.Columns.Add("Branch", L.Get("ui.col.branch"));
            _gridResult.Columns.Add("FileVersion", L.Get("ui.col.fileVersion"));
            _gridResult.Columns.Add("Required", L.Get("ui.col.required"));
            _gridResult.Columns.Add("Release", L.Get("ui.col.release"));
            _gridResult.Columns.Add("Risk", L.Get("ui.col.risk"));
            _gridResult.Columns.Add("Reason", L.Get("ui.col.reason"));
            _gridResult.Columns["Reason"].Width = 260;

            var middle = new Panel { Dock = DockStyle.Fill };
            middle.Controls.Add(_gridResult); middle.Controls.Add(_txtOsInfo);
            _gridResult.BringToFront();
            root.Controls.Add(middle);

            _btnGoPlan = new Button { Text = L.Get("ui.button.nextPlan"), Dock = DockStyle.Right, Width = 200, Height = 34, Font = new Font(L.FontName, 10f, FontStyle.Bold), Enabled = false };
            _btnGoPlan.Click += (s, e) => { BuildPlansUi(); _tabs.SelectedTab = _tabPlan; };
            root.Controls.Add(_btnGoPlan);

            page.Controls.Add(root);
            return page;
        }

        private TabPage BuildPlanTab()
        {
            var page = new TabPage(L.Get("ui.tab.plan"));
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1, Padding = new Padding(12) };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 30));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));

            root.Controls.Add(new Label { Text = L.Get("ui.plan.hint"), Dock = DockStyle.Fill, Font = new Font(L.FontName, 9f) });

            _planList = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = true, Font = new Font(L.FontName, 9f) };
            _planList.Columns.Add(L.Get("ui.plan.col.branch"), 130);
            _planList.Columns.Add(L.Get("ui.plan.col.current"), 130);
            _planList.Columns.Add(L.Get("ui.plan.col.required"), 130);
            _planList.Columns.Add("KB", 100);
            _planList.Columns.Add(L.Get("ui.plan.col.os"), 190);
            _planList.Columns.Add(L.Get("ui.plan.col.note"), 260);
            _planList.DoubleClick += (s, e) => OpenSelectedPlanPage();
            _planList.SelectedIndexChanged += (s, e) => OnPlanSelected();
            root.Controls.Add(_planList);

            var bottom = new Panel { Dock = DockStyle.Fill, Height = 48 };
            _btnOpenPage = new Button { Text = L.Get("ui.button.openPage"), Location = new Point(0, 6), Width = 140, Height = 34, Font = new Font(L.FontName, 9f) };
            _btnOpenPage.Click += (s, e) => OpenSelectedPlanPage();
            var btnNext = new Button { Text = L.Get("ui.button.nextFix"), Location = new Point(150, 6), Width = 170, Height = 34, Font = new Font(L.FontName, 10f, FontStyle.Bold) };
            btnNext.Click += (s, e) => { if (_selectedPlan == null) { MessageBox.Show(L.Get("msg.selectPlan")); return; } _tabs.SelectedTab = _tabFix; };
            var btnCopy = new Button { Text = L.Get("ui.button.copyLinks"), Location = new Point(330, 6), Width = 160, Height = 34, Font = new Font(L.FontName, 9f) };
            btnCopy.Click += (s, e) => CopyPlanLinks();
            bottom.Controls.Add(_btnOpenPage); bottom.Controls.Add(btnNext); bottom.Controls.Add(btnCopy);
            root.Controls.Add(bottom);

            page.Controls.Add(root);
            return page;
        }

        private TabPage BuildFixTab()
        {
            var page = new TabPage(L.Get("ui.tab.fix"));
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 6, ColumnCount = 2, Padding = new Padding(14) };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 130));
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            for (int i = 0; i < 6; i++) root.RowStyles.Add(new RowStyle(SizeType.Absolute, i == 5 ? 100 : i == 0 ? 34 : 40));

            root.Controls.Add(new Label { Text = L.Get("ui.label.target"), TextAlign = ContentAlignment.MiddleRight, Font = new Font(L.FontName, 9f) }, 0, 0);
            _cmbBranch = new ComboBox { Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList, Font = new Font(L.FontName, 9f) };
            _cmbBranch.SelectedIndexChanged += (s, e) => OnComboPlanChanged();
            root.Controls.Add(_cmbBranch, 1, 0);

            root.Controls.Add(new Label { Text = L.Get("ui.label.source"), TextAlign = ContentAlignment.MiddleRight, Font = new Font(L.FontName, 9f) }, 0, 1);
            var sourcePanel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            _txtPackagePath = new TextBox { Width = 560, Font = new Font("Consolas", 9f) };
            _btnPickPackage = new Button { Text = L.Get("ui.button.pickPackage"), Width = 140, Height = 30, Font = new Font(L.FontName, 9f) };
            _btnPickPackage.Click += (s, e) => PickPackage();
            sourcePanel.Controls.Add(_txtPackagePath); sourcePanel.Controls.Add(_btnPickPackage);
            root.Controls.Add(sourcePanel, 1, 1);

            root.Controls.Add(new Label { Text = L.Get("ui.label.mode"), TextAlign = ContentAlignment.MiddleRight, Font = new Font(L.FontName, 9f) }, 0, 2);
            var modePanel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            _cmbMode = new ComboBox { Width = 460, DropDownStyle = ComboBoxStyle.DropDownList, Font = new Font(L.FontName, 9f) };
            _cmbMode.Items.Add(L.Get("ui.mode.wua"));
            _cmbMode.Items.Add(L.Get("ui.mode.online"));
            _cmbMode.Items.Add(L.Get("ui.mode.offline"));
            _cmbMode.SelectedIndex = 0;
            _cmbMode.SelectedIndexChanged += (s, e) => UpdateSourceVisibility();
            modePanel.Controls.Add(_cmbMode);
            root.Controls.Add(modePanel, 1, 2);

            var actionPanel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            _btnFix = new Button { Text = L.Get("ui.button.fix"), Width = 280, Height = 38, Font = new Font(L.FontName, 10f, FontStyle.Bold), BackColor = Color.FromArgb(0, 120, 215), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            _btnFix.Click += (s, e) => DoFix();
            var btnOpen2 = new Button { Text = L.Get("ui.button.openPageShort"), Width = 120, Height = 38, Font = new Font(L.FontName, 9f) };
            btnOpen2.Click += (s, e) => OpenSelectedPlanPage();
            actionPanel.Controls.Add(_btnFix); actionPanel.Controls.Add(btnOpen2);
            root.Controls.Add(new Label { Text = "", TextAlign = ContentAlignment.MiddleRight }, 0, 3);
            root.Controls.Add(actionPanel, 1, 3);

            _progress = new ProgressBar { Dock = DockStyle.Fill, Height = 18, Style = ProgressBarStyle.Continuous };
            _lblProgress = new Label { Text = "", Dock = DockStyle.Fill, Font = new Font(L.FontName, 9f) };
            root.Controls.Add(new Label { Text = L.Get("ui.label.progress"), TextAlign = ContentAlignment.MiddleRight, Font = new Font(L.FontName, 9f) }, 0, 4);
            var progPanel = new Panel { Dock = DockStyle.Fill };
            progPanel.Controls.Add(_progress); _progress.Dock = DockStyle.Top;
            root.Controls.Add(progPanel, 1, 4);

            _txtLog = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9f), BackColor = Color.FromArgb(245, 245, 245) };
            root.Controls.Add(new Label { Text = L.Get("ui.label.log"), TextAlign = ContentAlignment.TopRight, Font = new Font(L.FontName, 9f) }, 0, 5);
            root.Controls.Add(_txtLog, 1, 5);

            page.Controls.Add(root);
            return page;
        }

        private TabPage BuildLogTab()
        {
            var page = new TabPage(L.Get("ui.tab.logs"));
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, Padding = new Padding(10) };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            var bar = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            var btnClear = new Button { Text = L.Get("ui.button.clearLog"), Width = 120, Height = 30, Font = new Font(L.FontName, 9f) };
            btnClear.Click += delegate { if (_txtAllLog != null) _txtAllLog.Clear(); };
            var btnCopy = new Button { Text = L.Get("ui.button.copyLog"), Width = 120, Height = 30, Font = new Font(L.FontName, 9f) };
            btnCopy.Click += delegate { try { if (_txtAllLog != null && !string.IsNullOrEmpty(_txtAllLog.Text)) Clipboard.SetText(_txtAllLog.Text); } catch { } };
            var lbl = new Label { Text = "实时日志（目标扫描与本机修复的完整输出）", AutoSize = true, Padding = new Padding(8, 7, 0, 0), Font = new Font(L.FontName, 9f), ForeColor = Color.FromArgb(90, 90, 90) };
            bar.Controls.Add(btnClear); bar.Controls.Add(btnCopy); bar.Controls.Add(lbl);
            root.Controls.Add(bar, 0, 0);
            _txtAllLog = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Both, WordWrap = false, Font = new Font("Consolas", 9.5f), BackColor = Color.FromArgb(250, 250, 250) };
            root.Controls.Add(_txtAllLog, 0, 1);
            page.Controls.Add(root);
            return page;
        }

        private void AppendGlobalLogLine(string line)
        {
            if (_txtAllLog == null || string.IsNullOrEmpty(line)) return;
            if (_txtAllLog.InvokeRequired) { try { _txtAllLog.BeginInvoke((Action)delegate { AppendGlobalLogLine(line); }); } catch { } return; }
            if (_txtAllLog.TextLength > 500000) _txtAllLog.Text = "";
            _txtAllLog.AppendText(line + Environment.NewLine);
            _txtAllLog.SelectionStart = _txtAllLog.Text.Length;
            _txtAllLog.ScrollToCaret();
        }
        private TabPage BuildReportTab()
        {
            var page = new TabPage(L.Get("ui.tab.report"));
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, Padding = new Padding(12) };
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));
            _txtReport = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, Font = new Font("Consolas", 9f), BackColor = Color.White, ScrollBars = ScrollBars.Vertical };
            root.Controls.Add(_txtReport);
            var bottom = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            _btnRescan = new Button { Text = L.Get("ui.button.rescanReport"), Width = 190, Height = 34, Font = new Font(L.FontName, 9f) };
            _btnRescan.Click += (s, e) => { DoScan(); _tabs.SelectedTab = _tabReport; };
            _btnExportReport = new Button { Text = L.Get("ui.button.exportReport"), Width = 150, Height = 34, Font = new Font(L.FontName, 9f) };
            _btnExportReport.Click += (s, e) => ExportReport();
            bottom.Controls.Add(_btnRescan); bottom.Controls.Add(_btnExportReport);
            root.Controls.Add(bottom);
            page.Controls.Add(root);
            return page;
        }

        private TabPage BuildAboutTab()
        {
            var page = new TabPage(L.Get("ui.tab.about"));
            // FlowLayoutPanel 按添加顺序自上而下排列，不会出现 Dock.Top 的逆序问题。
            var root = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown,
                WrapContents = false, AutoScroll = true, Padding = new Padding(24, 18, 24, 18),
                BackColor = Color.White
            };

            root.Controls.Add(new Label
            {
                Text = L.Get("about.title"), Font = new Font(L.FontName, 14f, FontStyle.Bold),
                AutoSize = true, Margin = new Padding(0, 0, 0, 10)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.version") + GetAppVersion(),
                Font = new Font(L.FontName, 10f), AutoSize = true, Margin = new Padding(0, 0, 0, 6)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.desc"), Font = new Font(L.FontName, 9f),
                AutoSize = true, Margin = new Padding(0, 0, 0, 6), MaximumSize = new Size(900, 0)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.license"), Font = new Font(L.FontName, 9f),
                AutoSize = true, Margin = new Padding(0, 4, 0, 4), MaximumSize = new Size(900, 0)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.links"), Font = new Font(L.FontName, 10f, FontStyle.Bold),
                AutoSize = true, Margin = new Padding(0, 16, 0, 8)
            });

            AddLinkRow(root, L.Get("about.link.toolRepo"), "https://github.com/Nancy521926/IISHotFixer");
            AddLinkRow(root, L.Get("about.link.upstream"), "https://github.com/cuiwenyuan/DotNet.NemesIIS.Hot.Fix");
            AddLinkRow(root, L.Get("about.link.utilRepo"), "https://github.com/cuiwenyuan/DotNet.Util");
            AddLinkRow(root, L.Get("about.link.utilNuget"), "https://www.nuget.org/packages/Wangcaisoft.DotNet.Util");
            AddLinkRow(root, L.Get("about.link.newlifeCore"), "https://www.nuget.org/packages/NewLife.Core");
            AddLinkRow(root, L.Get("about.link.releaseNotes"), "https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update");
            AddLinkRow(root, L.Get("about.link.msrc"), "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748");

            root.Controls.Add(new Label
            {
                Text = L.Get("about.iconsrc"), Font = new Font(L.FontName, 8f), ForeColor = Color.FromArgb(110, 110, 110),
                AutoSize = true, Margin = new Padding(0, 14, 0, 0), MaximumSize = new Size(900, 0)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.footer"), Font = new Font(L.FontName, 8f), ForeColor = Color.FromArgb(110, 110, 110),
                AutoSize = true, Margin = new Padding(0, 4, 0, 0)
            });

            page.Controls.Add(root);
            return page;
        }

        private void AddLinkRow(FlowLayoutPanel root, string label, string url)
        {
            var row = new Panel { Size = new Size(900, 22), Margin = new Padding(0, 1, 0, 1) };
            var nameLabel = new Label
            {
                Text = label, AutoSize = true, Font = new Font(L.FontName, 9f),
                Location = new Point(0, 2), Width = 260
            };
            // 部分官方 URL 很长（如微软 2026-12-08 release notes），8pt 才能在 900px 行宽内单行显示，避免换行压到下一行链接。
            var link = new LinkLabel
            {
                Text = url, AutoSize = true, Font = new Font(L.FontName, 8f),
                LinkColor = Color.FromArgb(0, 102, 204), Location = new Point(266, 2)
            };
            link.Links.Add(0, link.Text.Length, url);
            link.LinkClicked += (s, e) =>
            {
                try
                {
                    string target = e.Link.LinkData as string ?? url;
                    System.Diagnostics.Process.Start(target);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(L.Get("msg.browserFail") + ex.Message, L.Get("msg.error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            };
            row.Controls.Add(link);
            row.Controls.Add(nameLabel);
            root.Controls.Add(row);
        }

        private static string GetAppVersion()
        {
            try
            {
                var asm = typeof(MainForm).Assembly;
                var v = asm.GetName().Version;
                if (v != null) return v.ToString();
            }
            catch (Exception) { }
            return "1.0.0.0";
        }

        // ---------------- 行为 ----------------
        private void OnLanguageChanged(object sender, EventArgs e)
        {
            if (_rebuilding) return;
            ToolStripComboBox cmb = sender as ToolStripComboBox;
            if (cmb == null || cmb.SelectedIndex < 0) return;
            AppLanguage target = cmb.SelectedIndex == 1 ? AppLanguage.English : AppLanguage.Chinese;
            if (target == L.Language) return;
            L.Language = target;
            RebuildUi();
        }

        /// <summary>切换语言后重建所有控件文本，保留日志、扫描结果与当前步骤。</summary>
        private void RebuildUi()
        {
            _rebuilding = true;
            try
            {
                int mode = CurrentModeIndex();
                int tabIndex = _tabs == null ? 0 : _tabs.SelectedIndex;
                PatchPlan selected = _selectedPlan;
                string logs = _logLines.Count == 0 ? string.Empty : string.Join("\r\n", _logLines.ToArray()) + "\r\n";

                Controls.Clear();
                InitializeLayout();
                _cmbLanguage.SelectedIndex = L.Language == AppLanguage.English ? 1 : 0;
                _txtLog.Text = logs;
                RefreshPrivilegeLabel();

                if (_snapshot != null) RenderScan(_snapshot);
                if (_plans != null && _plans.Count > 0)
                {
                    BuildPlansUi();
                    if (selected != null)
                    {
                        for (int i = 0; i < _cmbBranch.Items.Count; i++)
                        {
                            var p = _cmbBranch.Items[i] as PatchPlan;
                            if (p != null && p.Branch == selected.Branch && p.KbNumber == selected.KbNumber)
                            {
                                _cmbBranch.SelectedIndex = i;
                                break;
                            }
                        }
                        for (int i = 0; i < _planList.Items.Count; i++)
                        {
                            var p = _planList.Items[i].Tag as PatchPlan;
                            if (p != null && p.Branch == selected.Branch && p.KbNumber == selected.KbNumber)
                            {
                                _planList.Items[i].Selected = true;
                                break;
                            }
                        }
                    }
                }
                if (_cmbMode.Items.Count > 0 && mode >= 0 && mode < _cmbMode.Items.Count)
                    _cmbMode.SelectedIndex = mode;
                UpdateSourceVisibility();
                if (_tabs.TabCount > 0 && tabIndex >= 0 && tabIndex < _tabs.TabCount)
                    _tabs.SelectedIndex = tabIndex;
            }
            finally
            {
                _rebuilding = false;
            }
        }

        private void RefreshPrivilegeLabel()
        {
            bool admin = PrivilegeHelper.IsAdministrator();
            _lblPrivilege.Text = admin ? L.Get("ui.privilege.admin") : L.Get("ui.privilege.user");
            _lblPrivilege.ForeColor = admin ? Color.FromArgb(16, 124, 16) : Color.FromArgb(190, 120, 0);
        }

        private void DoScan()
        {
            try
            {
                _statusLabel.Text = L.Get("ui.status.scanning");
                var service = new ScanService(_osReader, _netFxReader, _files, _iis);
                _snapshot = service.Scan();
                RenderScan(_snapshot);
                _statusLabel.Text = L.Get("ui.status.scanned") + DateTime.Now.ToString("HH:mm:ss");
                AppendLog(L.Get("msg.scanDoneLog") + (_snapshot.HasVulnerability ? L.Get("msg.foundVulnerable") : L.Get("msg.noVulnerable")), _snapshot.HasVulnerability ? LogLevel.Warning : LogLevel.Success);
            }
            catch (Exception ex)
            {
                _statusLabel.Text = L.Get("ui.status.failed");
                AppendLog(L.Get("msg.scanFailed") + ex.Message, LogLevel.Error);
                MessageBox.Show(L.Get("msg.scanFailed") + ex.Message, L.Get("msg.error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RenderScan(ScanSnapshot snap)
        {
            _txtOsInfo.Text =
                L.Get("msg.host") + snap.MachineName + "\r\n" +
                L.Get("msg.os") + snap.Os + "\r\n" +
                L.Get("msg.profileReason") + snap.Os.ProfileReason + "\r\n" +
                (snap.Os.IsProfileUncertain ? L.Get("ui.profileUncertain") + "\r\n" : string.Empty) +
                (PatchCatalog.IsOutOfSupport(snap.Os.Profile) ? L.Get("ui.osUnsupported") + "\r\n" : string.Empty) +
                L.Get("msg.iis") + (snap.Iis.IisInstalled ? L.Get("ui.yes") : L.Get("ui.no")) +
                L.Get("msg.aspnet") + (snap.Iis.AspNetRegistered ? L.Get("ui.registered") : L.Get("ui.unregistered")) + L.Get("msg.w3svc") + snap.Iis.W3SvcStatus + "\r\n" +
                snap.Iis.Detail;

            _gridResult.Rows.Clear();
            foreach (var f in snap.Frameworks)
            {
                int row = _gridResult.Rows.Add(
                    f.DisplayName,
                    f.FileVersion ?? L.Get("text.unreadable"),
                    f.RequiredVersion ?? L.Get("text.none"),
                    f.Release.ToString(),
                    ReportGenerator.RiskText(f.Risk),
                    f.RiskReason);
                ColorizeRiskRow(_gridResult.Rows[row], f.Risk);
            }

            if (snap.HasVulnerability)
            {
                _lblOverall.Text = L.Get("ui.overall.vulnerable");
                _lblOverall.ForeColor = Color.FromArgb(200, 30, 30);
                _btnGoPlan.Enabled = true;
            }
            else
            {
                bool hasUnknown = false;
                foreach (var f in snap.Frameworks) if (f.Risk == RiskLevel.Unknown) hasUnknown = true;
                _lblOverall.Text = hasUnknown ? L.Get("ui.overall.unknown") : L.Get("ui.overall.safe");
                _lblOverall.ForeColor = hasUnknown ? Color.FromArgb(190, 120, 0) : Color.FromArgb(16, 124, 16);
                _btnGoPlan.Enabled = snap.Frameworks.Count > 0;
            }
            _txtReport.Text = ReportGenerator.Generate(snap);
        }

        private static void ColorizeRiskRow(DataGridViewRow row, RiskLevel risk)
        {
            Color c;
            switch (risk)
            {
                case RiskLevel.Vulnerable: c = Color.FromArgb(255, 220, 220); break;
                case RiskLevel.Safe: c = Color.FromArgb(220, 245, 220); break;
                case RiskLevel.Unknown: c = Color.FromArgb(255, 245, 210); break;
                default: c = Color.White; break;
            }
            row.DefaultCellStyle.BackColor = c;
        }

        private void BuildPlansUi()
        {
            if (_snapshot == null) DoScan();
            _plans = FixPlanBuilder.Build(_snapshot);
            string patchDir = OfflinePackageStore.EnsureDirectory(OfflinePackageStore.DefaultDirectory);
            int localCount = OfflinePackageStore.AttachLocalPackages(_plans, patchDir);
            _planList.Items.Clear();
            _cmbBranch.Items.Clear();
            foreach (var p in _plans)
            {
                string note = p.Note ?? "";
                if (!string.IsNullOrEmpty(p.LocalPackage))
                    note = "[" + L.Get("ui.plan.localTag") + "] " + Path.GetFileName(p.LocalPackage) +
                           (note.Length > 0 ? "  " + note : "");
                var item = new ListViewItem(new[] {
                    p.DisplayName, p.CurrentVersion ?? "-", p.RequiredVersion, p.KbNumber ?? "-",
                    p.OsProfileName, note });
                item.Tag = p;
                _planList.Items.Add(item);
                _cmbBranch.Items.Add(p);
            }
            if (localCount > 0)
                AppendLog(L.Get("msg.offlineLocalFound") + localCount + L.Get("msg.offlineLocalFoundTail") + patchDir, LogLevel.Info);
            else
                AppendLog(L.Get("msg.offlinePatchDir") + patchDir, LogLevel.Info);
            if (_plans.Count > 0)
            {
                _planList.Items[0].Selected = true;
                _cmbBranch.SelectedIndex = 0;
            }
        }

        private void OnPlanSelected()
        {
            if (_planList.SelectedItems.Count == 0) { _selectedPlan = null; return; }
            _selectedPlan = _planList.SelectedItems[0].Tag as PatchPlan;
        }

        private void OnComboPlanChanged()
        {
            if (_cmbBranch.SelectedItem is PatchPlan p)
            {
                _selectedPlan = p;
                _txtPackagePath.Text = string.Empty;
            }
        }

        private void UpdateSourceVisibility()
        {
            // WUA 模式下不需要补丁包来源；另两种模式需要。
            bool needSource = _cmbMode != null && _cmbMode.SelectedIndex > 0;
            _txtPackagePath.Enabled = needSource;
            _btnPickPackage.Enabled = needSource;
        }

        private int CurrentModeIndex()
        {
            return _cmbMode == null ? 0 : _cmbMode.SelectedIndex;
        }

        private void OpenSelectedPlanPage()
        {
            PatchPlan p = _selectedPlan;
            if (_planList.SelectedItems.Count > 0 && _planList.SelectedItems[0].Tag is PatchPlan lp) p = lp;
            if (p == null) { MessageBox.Show(L.Get("msg.selectPlan")); return; }
            try
            {
                System.Diagnostics.Process.Start(p.OfficialPageUrl);
                AppendLog(L.Get("msg.openPageLog") + p.OfficialPageUrl, LogLevel.Info);
            }
            catch (Exception ex)
            {
                MessageBox.Show(L.Get("msg.browserFail") + ex.Message);
            }
        }

        /// <summary>把所选修复方案的官方补丁下载链接复制到剪贴板（离线可用，供别的设备下载后导回）。</summary>
        private void CopyPlanLinks()
        {
            var targets = new List<PatchPlan>();
            foreach (ListViewItem it in _planList.SelectedItems)
            {
                var p = it.Tag as PatchPlan;
                if (p != null && !targets.Contains(p)) targets.Add(p);
            }
            if (targets.Count == 0 && _selectedPlan != null) targets.Add(_selectedPlan);
            if (targets.Count == 0) { MessageBox.Show(L.Get("msg.selectPlan")); return; }

            var sb = new System.Text.StringBuilder();
            foreach (var p in targets)
            {
                string head = p.DisplayName + (string.IsNullOrEmpty(p.KbNumber) ? "" : "  (KB" + p.KbNumber + ")");
                if (sb.Length > 0) sb.AppendLine();
                sb.AppendLine(head);
                if (string.IsNullOrEmpty(p.KbNumber))
                {
                    sb.AppendLine("  " + L.Get("msg.copyLinksNoKb"));
                    if (!string.IsNullOrEmpty(p.OfficialPageUrl)) sb.AppendLine("  " + L.Get("msg.copyLinksNotes") + p.OfficialPageUrl);
                    continue;
                }
                if (!string.IsNullOrEmpty(p.OfficialPageUrl)) sb.AppendLine("  " + L.Get("msg.copyLinksPage") + p.OfficialPageUrl);
                if (!string.IsNullOrEmpty(p.CatalogSearchUrl)) sb.AppendLine("  " + L.Get("msg.copyLinksCatalog") + p.CatalogSearchUrl);
                if (!string.IsNullOrEmpty(p.SuggestedFileName)) sb.AppendLine("  " + L.Get("msg.copyLinksFile") + p.SuggestedFileName);
            }
            try
            {
                Clipboard.SetText(sb.ToString());
                AppendLog(L.Get("msg.copyLinksOk") + targets.Count, LogLevel.Success);
            }
            catch (Exception ex)
            {
                MessageBox.Show(L.Get("msg.copyLinksFail") + ex.Message, L.Get("msg.error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void PickPackage()
        {
            using (var ofd = new OpenFileDialog())
            {
                ofd.Title = L.Get("dlg.package.title");
                ofd.Filter = L.Get("dlg.package.filter");
                string patchDir = OfflinePackageStore.EnsureDirectory(OfflinePackageStore.DefaultDirectory);
                if (Directory.Exists(patchDir)) ofd.InitialDirectory = patchDir;
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    _txtPackagePath.Text = ofd.FileName;
                    AppendLog(L.Get("msg.packageSelected") + ofd.FileName, LogLevel.Info);
                }
            }
        }

        private void DoFix()
        {
            // 优先用列表中的选中行（支持多选）；没有选中行时回退到下拉框/上次选择。
            var plans = new List<PatchPlan>();
            foreach (ListViewItem item in _planList.SelectedItems)
            {
                var sp = item.Tag as PatchPlan;
                if (sp != null && !plans.Contains(sp)) plans.Add(sp);
            }
            if (plans.Count == 0)
            {
                var cp = _cmbBranch.SelectedItem as PatchPlan ?? _selectedPlan;
                if (cp != null) plans.Add(cp);
            }
            if (plans.Count == 0) { MessageBox.Show(L.Get("msg.selectPlan")); return; }

            int mode = CurrentModeIndex();
            string source = (_txtPackagePath.Text ?? string.Empty).Trim();
            bool offline = mode == 2;
            string patchDir = OfflinePackageStore.EnsureDirectory(OfflinePackageStore.DefaultDirectory);
            if (offline)
            {
                int localCount = OfflinePackageStore.AttachLocalPackages(plans, patchDir);
                if (localCount > 0)
                    AppendLog(L.Get("msg.offlineLocalFound") + localCount + L.Get("msg.offlineLocalFoundTail") + patchDir, LogLevel.Info);
            }
            bool manualSource = source.Length > 0 && File.Exists(source);

            // WUA/在线模式必须有官方 KB；离线模式允许 KB 为空（停更系统），只要磁盘上有对应补丁包。
            var fixable = new List<PatchPlan>();
            foreach (var cp in plans)
            {
                bool usable = offline
                    ? (!string.IsNullOrEmpty(cp.LocalPackage) || manualSource || !string.IsNullOrEmpty(cp.KbNumber))
                    : !string.IsNullOrEmpty(cp.KbNumber);
                if (!usable)
                    AppendLog(L.Get("msg.noOfficialFix") + " " + cp.DisplayName, LogLevel.Warning);
                else fixable.Add(cp);
            }
            if (fixable.Count == 0)
            {
                PatchPlan first = plans[0];
                string extra = offline
                    ? "\r\n\r\n" + L.Get("msg.offlineHowTo") + "\r\n" + patchDir
                    : string.Empty;
                MessageBox.Show(L.Get("msg.noOfficialFix") + "\r\n\r\n" + (first.Note ?? string.Empty) + extra,
                    L.Get("msg.hint"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (offline && source.Length == 0 && OfflinePackageStore.ListPackages(patchDir).Count == 0)
            {
                MessageBox.Show(L.Get("msg.offlineNeedPackage"), L.Get("msg.hint"), MessageBoxButtons.OK, MessageBoxIcon.Information);
                PickPackage();
                source = (_txtPackagePath.Text ?? string.Empty).Trim();
                if (source.Length == 0 && OfflinePackageStore.ListPackages(patchDir).Count == 0) return;
            }
            if (mode == 1 && source.Length == 0)
            {
                var r = MessageBox.Show(
                    L.Get("msg.onlineNeedUrl"),
                    L.Get("dlg.getUrl"), MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
                if (r == DialogResult.OK) OpenSelectedPlanPage();
                return;
            }

            bool admin = PrivilegeHelper.IsAdministrator();
            if (!admin)
            {
                var r = MessageBox.Show(
                    L.Get("msg.needElevate"),
                    L.Get("dlg.elevate"), MessageBoxButtons.OKCancel, MessageBoxIcon.Question);
                if (r != DialogResult.OK) return;
                RestartAsAdmin();
                return;
            }

            _btnFix.Enabled = false;
            _fixNeedsRestart = false;
            _progress.Value = 0;
            var bw = new BackgroundWorker { WorkerReportsProgress = true };
            bw.DoWork += (s, e) => FixWorker(fixable, source, mode, bw);
            bw.ProgressChanged += (s, e) => { _progress.Value = Math.Max(0, Math.Min(100, e.ProgressPercentage)); _lblProgress.Text = e.UserState as string; };
            bw.RunWorkerCompleted += (s, e) =>
            {
                _btnFix.Enabled = true;
                if (e.Error != null)
                {
                    AppendLog(L.Get("msg.fixException") + e.Error.Message, LogLevel.Error);
                    MessageBox.Show(L.Get("msg.fixException") + e.Error.Message, L.Get("msg.error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                else
                {
                    AppendLog(L.Get("msg.fixDone"), LogLevel.Info);
                    if (_fixNeedsRestart)
                    {
                        AppendLog(L.Get("msg.restartBeforeVerify"), LogLevel.Warning);
                        var rr = MessageBox.Show(L.Get("msg.restartNowAsk"), L.Get("msg.hint"), MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
                        if (rr == DialogResult.Yes)
                        {
                            AppendLog(L.Get("msg.rebooting"), LogLevel.Info);
                            try
                            {
                                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                                    "shutdown.exe", "/r /t 10 /c \"IISHotFixer: .NET Framework update requires restart\"")
                                { CreateNoWindow = true, UseShellExecute = false });
                            }
                            catch (Exception ex)
                            {
                                AppendLog(L.Get("msg.fixException") + ex.Message, LogLevel.Error);
                            }
                        }
                        else
                        {
                            AppendLog(L.Get("msg.rebootManual"), LogLevel.Info);
                        }
                    }
                    else
                    {
                        var r = MessageBox.Show(L.Get("msg.reverifyAsk"), L.Get("dlg.reverify"), MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
                        if (r == DialogResult.Yes) { DoScan(); _tabs.SelectedTab = _tabReport; }
                    }
                }
            };
            bw.RunWorkerAsync();
        }

        private void FixWorker(List<PatchPlan> plans, string source, int mode, BackgroundWorker bw)
        {
            int total = Math.Max(1, plans.Count);
            for (int idx = 0; idx < plans.Count; idx++)
            {
                PatchPlan plan = plans[idx];
                int basePct = idx * 100 / total;
                int span = 100 / total;
                try
                {
                    if (!string.IsNullOrEmpty(plan.KbNumber))
                    {
                        bw.ReportProgress(basePct + 5, L.Get("progress.checkInstalled") + plan.KbNumber + " ...");
                        var probe = new WuaInstaller();
                        if (probe.IsInstalled(plan.KbNumber))
                        {
                            AppendLog(L.Get("msg.alreadyInstalled") + plan.KbNumber + L.Get("msg.alreadyInstalledTail"), LogLevel.Info);
                            _fixNeedsRestart = true;
                            continue;
                        }
                    }
                    if (mode == 0)
                    {
                        // WUA 一键安装：无需补丁包，由 Windows Update 自动匹配架构与下载
                        bw.ReportProgress(basePct + 10, L.Get("progress.wuaSearch") + plan.KbNumber + " ...");
                        var wua = new WuaInstaller();
                        var search = wua.Search(plan.KbNumber);
                        if (!string.IsNullOrEmpty(search.Error))
                            AppendLog(L.Get("msg.wuaSearchHint") + search.Error, LogLevel.Warning);
                        AppendLog(L.Get("msg.wuaFound") + search.FoundCount + L.Get("msg.wuaFoundSuffix") +
                                  (search.FirstTitle != null ? "：" + search.FirstTitle : ""), LogLevel.Info);
                        bw.ReportProgress(basePct + span * 40 / 100, L.Get("progress.wuaInstall"));
                        var install = wua.Install(plan.KbNumber, new DelegateProgress<string>(msg => AppendLog(msg, LogLevel.Info)));
                        AppendLog(install.Message, install.Success ? LogLevel.Success : LogLevel.Error);
                        if (install.RestartRequired)
                        {
                            _fixNeedsRestart = true;
                            AppendLog(L.Get("msg.restartNeeded"), LogLevel.Warning);
                        }
                        continue;
                    }

                    // mode 1/2：在线下载 或 离线导入本地包（优先用 patches 目录里按 KB 匹配到的包）
                    string pkgSource = !string.IsNullOrEmpty(plan.LocalPackage) ? plan.LocalPackage : source;
                    if (string.IsNullOrEmpty(pkgSource))
                    {
                        AppendLog(L.Get("msg.offlineNoLocal") + " " + plan.DisplayName, LogLevel.Warning);
                        continue;
                    }
                    string cacheDir = Path.Combine(Path.GetTempPath(), "IISHotFixer");
                    string pkgLower = pkgSource.ToLowerInvariant();
                    string ext = pkgLower.EndsWith(".msu") ? ".msu" : ".exe";
                    string dest = Path.Combine(cacheDir, "KB" + (plan.KbNumber ?? Path.GetFileNameWithoutExtension(pkgSource)) + "_" + plan.Branch + ext);
                    if (plan.LocalPackage != null)
                        AppendLog(L.Get("msg.offlineUseLocal") + pkgSource, LogLevel.Info);

                    var service = new FixService(_downloader, new SystemProcessRunner());

                    bw.ReportProgress(basePct + span * 5 / 100, L.Get("progress.acquire"));
                    var acquire = service.Acquire(pkgSource, dest, null);
                    AppendLog(acquire.Message, acquire.Success ? LogLevel.Info : LogLevel.Error);
                    if (!acquire.Success) continue;

                    bw.ReportProgress(basePct + span * 30 / 100, L.Get("progress.verifySig"));
                    var sig = service.VerifySignature(acquire.LocalPath);
                    AppendLog(L.Get("msg.sigPrefix") + sig.Message + (sig.SignerName != null ? L.Get("msg.signer") + sig.SignerName : ""), sig.Valid ? LogLevel.Success : LogLevel.Error);
                    if (!sig.Valid)
                    {
                        AppendLog(L.Get("msg.sigAborted"), LogLevel.Error);
                        continue;
                    }

                    bw.ReportProgress(basePct + span * 55 / 100, L.Get("progress.installSilent"));
                    var install2 = service.Install(acquire.LocalPath, plan.PackageKind, true);
                    AppendLog(install2.Message, install2.Success ? LogLevel.Success : LogLevel.Error);
                    if (!install2.Success) continue;

                    bw.ReportProgress(basePct + span * 90 / 100, L.Get("progress.waitVerify"));
                    if (install2.RestartRequired)
                    {
                        _fixNeedsRestart = true;
                        AppendLog(L.Get("msg.restartNeeded"), LogLevel.Warning);
                    }
                }
                catch (Exception ex)
                {
                    AppendLog(L.Get("msg.fixException") + ex.Message, LogLevel.Error);
                }
            }
            bw.ReportProgress(100, L.Get("progress.done"));
        }

        private void RestartAsAdmin()
        {
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = Application.ExecutablePath,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                System.Diagnostics.Process.Start(psi);
                Application.Exit();
            }
            catch (Exception ex)
            {
                MessageBox.Show(L.Get("msg.elevateFail") + ex.Message, L.Get("msg.error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ExportReport()
        {
            if (_snapshot == null) { MessageBox.Show(L.Get("msg.scanFirst")); return; }
            using (var sfd = new SaveFileDialog())
            {
                sfd.Title = L.Get("dlg.export.title");
                sfd.Filter = L.Get("dlg.export.filter");
                sfd.FileName = L.Get("dlg.export.prefix") + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".txt";
                if (sfd.ShowDialog(this) == DialogResult.OK)
                {
                    try
                    {
                        File.WriteAllText(sfd.FileName, ReportGenerator.Generate(_snapshot), System.Text.Encoding.UTF8);
                        AppendLog(L.Get("msg.exported") + sfd.FileName, LogLevel.Success);
                    }
                    catch (Exception ex) { MessageBox.Show(L.Get("msg.exportFail") + ex.Message); }
                }
            }
        }

        private void AppendLog(string message, LogLevel level)
        {
            if (_txtLog.InvokeRequired)
            {
                _txtLog.BeginInvoke(new Action(() => AppendLog(message, level)));
                return;
            }
            string prefix = "[" + DateTime.Now.ToString("HH:mm:ss") + "] ";
            string line = prefix + message;
            _logLines.Add(line);
            _txtLog.AppendText(line + "\r\n");
            _txtLog.SelectionStart = _txtLog.Text.Length;
            _txtLog.ScrollToCaret();
            AppendGlobalLogLine(line);
        }

        internal sealed class LogItem { }
    }
}

