using System;
using System.Collections.Generic;
using System.Globalization;

namespace IISHotFixer.Core
{
    /// <summary>界面语言。</summary>
    public enum AppLanguage
    {
        Chinese,
        English
    }

    /// <summary>
    /// 内置双语字符串表。中文与英文通过同一个 Add(key, zh, en) 写入两本字典，
    /// 从结构上保证键集合完全一致；不生成卫星程序集，保持单文件 EXE 与零第三方依赖。
    /// </summary>
    public static class L
    {
        private static readonly Dictionary<string, string> _zh = new Dictionary<string, string>(StringComparer.Ordinal);
        private static readonly Dictionary<string, string> _en = new Dictionary<string, string>(StringComparer.Ordinal);
        private static AppLanguage _language = AppLanguage.Chinese;

        static L()
        {
            Build();
        }

        /// <summary>当前语言。</summary>
        public static AppLanguage Language
        {
            get { return _language; }
            set { _language = value; }
        }

        /// <summary>按系统 UI 区域自动选择：zh* → 中文，其余 → 英文。</summary>
        public static void InitializeFromSystem()
        {
            CultureInfo culture = CultureInfo.CurrentUICulture;
            if (culture == null) culture = CultureInfo.InstalledUICulture;
            string name = culture == null ? string.Empty : culture.Name ?? string.Empty;
            _language = name.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
                ? AppLanguage.Chinese : AppLanguage.English;
        }

        /// <summary>按 key 取当前语言文本；缺失时返回醒目的占位符，便于自测暴露漏译。</summary>
        public static string Get(string key)
        {
            Dictionary<string, string> dict = _language == AppLanguage.English ? _en : _zh;
            string value;
            if (key != null && dict.TryGetValue(key, out value)) return value;
            return "!!" + (key ?? "null") + "!!";
        }

        /// <summary>带格式化参数的文本。</summary>
        public static string Format(string key, params object[] args)
        {
            return string.Format(CultureInfo.InvariantCulture, Get(key), args);
        }

        /// <summary>当前语言推荐使用的 UI 字体。</summary>
        public static string FontName
        {
            get { return _language == AppLanguage.English ? "Segoe UI" : "Microsoft YaHei UI"; }
        }

        /// <summary>供自测遍历的全部键。</summary>
        public static IEnumerable<string> AllKeys
        {
            get { return _zh.Keys; }
        }

        /// <summary>自测用：取指定语言的原始文本。</summary>
        public static string Peek(string key, AppLanguage language)
        {
            Dictionary<string, string> dict = language == AppLanguage.English ? _en : _zh;
            string value;
            return key != null && dict.TryGetValue(key, out value) ? value : null;
        }

        private static void Add(string key, string zh, string en)
        {
            if (_zh.ContainsKey(key))
                throw new InvalidOperationException("Duplicate localization key: " + key);
            _zh.Add(key, zh);
            _en.Add(key, en);
        }

        private static void Build()
        {
            // ---------- 窗口通用 ----------
            Add("app.title", "IISHotFixer 漏洞修复工具  ·  CVE-2026-142748", "IISHotFixer Vulnerability Fix Tool  ·  CVE-2026-142748");
            Add("ui.header.title", "CVE-2026-142748 漏洞检测与修复工具", "CVE-2026-142748 Detection and Fix Tool");
            Add("ui.header.sub", "针对 IIS + 经典 ASP.NET (.NET Framework) 远程代码执行漏洞 · 免安装绿色工具 · 零第三方依赖", "Remote code execution in IIS + classic ASP.NET (.NET Framework) · Portable, no-install · Zero third-party dependencies");
            Add("ui.language", "语言：", "Language:");
            Add("ui.status.ready", "就绪", "Ready");
            Add("ui.status.scanning", "正在检测...", "Scanning...");
            Add("ui.status.scanned", "检测完成 · ", "Scan complete · ");
            Add("ui.status.failed", "检测失败", "Scan failed");
            Add("msg.scanFailed", "检测失败: ", "Scan failed: ");
            Add("ui.tab.welcome", "1 · 说明", "1 · Overview");
            Add("ui.tab.scan", "2 · 环境检测", "2 · Scan");
            Add("ui.tab.plan", "3 · 修复方案", "3 · Fix Plan");
            Add("ui.tab.fix", "4 · 执行修复", "4 · Apply Fix");
            Add("ui.tab.report", "5 · 复验报告", "5 · Verification Report");
            Add("ui.tab.about", "6 · 关于", "6 · About");
            Add("ui.tab.logs", "7 · 日志", "7 · Logs");
            Add("ui.ready.log", "工具已就绪。点击【开始检测】评估本机 CVE-2026-142748 漏洞情况。", "Tool is ready. Click Start Scan to assess this machine for CVE-2026-142748.");
            Add("ui.privilege.admin", "● 当前：管理员权限", "● Current: Administrator");
            Add("ui.privilege.user", "○ 当前：普通权限（安装时将请求提权）", "○ Current: Standard user (elevation will be requested on install)");
            Add("ui.notScanned", "尚未检测", "Not scanned yet");
            Add("ui.overall.vulnerable", "⚠ 检测到漏洞：存在低于修复基线的 .NET Framework 分支", "⚠ VULNERABLE: a .NET Framework branch is below the fixed baseline");
            Add("ui.overall.unknown", "？ 部分分支无法判定，请检查日志", "? Some branches could not be determined; check the log");
            Add("ui.overall.safe", "✓ 未检测到受影响的分支", "✓ No affected branch detected");
            Add("ui.col.branch", ".NET 分支", ".NET Branch");
            Add("ui.col.fileVersion", "文件版本(判定依据)", "File Version (basis)");
            Add("ui.col.required", "修复基线", "Fixed Baseline");
            Add("ui.col.release", "Release", "Release");
            Add("ui.col.risk", "风险", "Risk");
            Add("ui.col.reason", "说明", "Details");
            Add("ui.plan.hint", "针对受影响分支，按本机系统动态匹配的官方更新；离线环境把 KB*.msu 放进程序目录 patches\\ 即自动匹配（双击一行打开官方页面）：", "Official updates matched to this machine's OS and affected branches; in offline environments drop KB*.msu into the patches\\ folder beside the exe for automatic matching (double-click a row to open the official page):");
            Add("ui.plan.col.branch", "分支", "Branch");
            Add("ui.plan.col.current", "当前版本", "Current");
            Add("ui.plan.col.required", "目标基线", "Target Baseline");
            Add("ui.plan.col.os", "操作系统", "Operating System");
            Add("ui.plan.col.note", "备注", "Notes");
            Add("ui.label.target", "目标方案：", "Target plan:");
            Add("ui.label.source", "补丁包来源：", "Package source:");
            Add("ui.label.mode", "修复方式：", "Fix method:");
            Add("ui.label.progress", "进度：", "Progress:");
            Add("ui.label.log", "执行日志：", "Log:");
            Add("ui.button.clearLog", "清空日志", "Clear log");
            Add("ui.button.copyLog", "复制日志", "Copy log");
            Add("ui.mode.wua", "① Windows Update 一键安装（推荐，无需手动下载补丁）", "① One-click install via Windows Update (recommended, no manual download)");
            Add("ui.mode.online", "② 在线下载补丁包 → 验签 → 安装（粘贴官方直链）", "② Download package → verify signature → install (paste an official direct URL)");
            Add("ui.mode.offline", "③ 离线导入本地补丁包 → 验签 → 安装（无网络服务器）", "③ Import local package → verify signature → install (offline servers)");
            Add("ui.button.start", "开始 →", "Start →");
            Add("ui.button.rescan", "重新检测", "Rescan");
            Add("ui.button.nextPlan", "下一步：查看修复方案 →", "Next: View fix plan →");
            Add("ui.button.nextFix", "下一步：执行修复 →", "Next: Apply fix →");
            Add("ui.button.openPage", "打开官方下载页", "Open official download page");
            Add("ui.button.openPageShort", "仅打开下载页", "Open page only");
            Add("ui.button.pickPackage", "选择本地补丁包", "Select local package");
            Add("ui.button.fix", "一键修复（安装→复验）", "One-click Fix (Install → Verify)");
            Add("ui.button.rescanReport", "重新检测并生成报告", "Rescan and generate report");
            Add("ui.button.exportReport", "导出报告到文件", "Export report to file");

            // ---------- 欢迎页长文本 ----------
            Add("ui.welcome.text",
                "漏洞简介\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "CVE-2026-142748（代号 NemesIIS）是 ASP.NET 运行时编译管线中的代码注入漏洞（CWE-94），CVSS 9.8。\r\n" +
                "未经身份认证的攻击者发送特制 HTTP 请求，即可在 IIS/ASP.NET 服务器上以 Web 应用进程权限执行任意代码。\r\n" +
                "影响 .NET Framework 3.5、4.6.2、4.7、4.7.1、4.7.2、4.8、4.8.1；.NET Core / .NET 5+ 不受影响。\r\n\r\n" +
                "本工具做什么\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "1. 检测本机操作系统、已安装的 .NET Framework 分支、IIS/ASP.NET 状态。\r\n" +
                "2. 以 System.Web.dll 的文件版本为判定依据（注册表 Version 会误判，不可靠）。\r\n" +
                "3. 按“操作系统 + .NET 版本”动态匹配微软官方 2026-12-08 安全更新（KB 号）。\r\n" +
                "4. 支持在线下载或离线导入补丁包，校验微软数字签名后静默安装，安装后自动复验。\r\n\r\n" +
                "使用建议\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "· 检测本身不需要管理员权限；只有安装补丁时才会请求 UAC 提权。\r\n" +
                "· 安装补丁后通常需要重启服务器或至少重启 IIS 才能彻底生效。\r\n" +
                "· 生产环境建议先在测试机验证。修复后如怀疑已被入侵，应轮换数据库连接串/API 密钥等机密。\r\n\r\n" +
                "开源与可验证性\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "本工具采用 MIT 开源协议，源代码公开。如对安全性有疑问，可自行检查代码并从源码编译。\r\n\r\n" +
                "免责声明\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "本工具仅用于授权范围内的安全加固。补丁包来自微软官方，请通过官方渠道获取。",
                "About the vulnerability\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "CVE-2026-142748 (NemesIIS) is a code-injection flaw (CWE-94, CVSS 9.8) in the ASP.NET runtime compilation pipeline.\r\n" +
                "An unauthenticated attacker can send a crafted HTTP request and execute arbitrary code on an IIS/ASP.NET server with the web application's privileges.\r\n" +
                "Affects .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 and 4.8.1; .NET Core / .NET 5+ are NOT affected.\r\n\r\n" +
                "What this tool does\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "1. Detects the OS, installed .NET Framework branches, and IIS/ASP.NET status.\r\n" +
                "2. Uses the FILE VERSION of System.Web.dll as the basis for judgment (the registry Version value can mislead).\r\n" +
                "3. Dynamically matches the official Microsoft 2026-12-08 security update (KB number) by OS + .NET version.\r\n" +
                "4. Supports online download or offline import of the package, verifies the Microsoft signature, installs silently, then re-verifies.\r\n\r\n" +
                "Recommendations\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "· Scanning needs no administrator rights; elevation is requested only when installing an update.\r\n" +
                "· A server restart (or at least an IIS restart) is normally required for the fix to take effect.\r\n" +
                "· Validate in a test environment first. If compromise is suspected, rotate database connection strings / API keys and other secrets.\r\n\r\n" +
                "Open source and verifiability\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "This tool is MIT licensed and its source code is public. If you have security concerns, inspect the code and build it from source yourself.\r\n\r\n" +
                "Disclaimer\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "For authorized security hardening only. Packages come from Microsoft official sources; obtain them through official channels.");

            // ---------- 关于页 ----------
            Add("about.title", "关于本程序", "About This Tool");
            Add("about.desc",
                "IISHotFixer 是一款免安装、零第三方依赖的绿色工具，用于检测并修复 Windows 上的 CVE-2026-142748（NemesIIS）远程代码执行漏洞。\r\n" +
                "支持 Windows 服务器与客户端，基于 .NET Framework 4.6.2 构建，双击即可运行。",
                "IISHotFixer is a portable, zero-third-party-dependency tool for detecting and remediating CVE-2026-142748 (NemesIIS) RCE on Windows.\r\n" +
                "It supports Windows Server and client, is built on .NET Framework 4.6.2, and runs by double-clicking.");
            Add("about.version", "版本：", "Version: ");
            Add("about.license",
                "开源协议：MIT。本工具为全开源项目（仓库地址见下方），任何人都可以审阅源代码、自行编译。\r\n" +
                "若对二进制文件的安全性有疑问，请自行检查代码并从源码编译，无需信任任何预编译分发包。",
                "License: MIT. This tool is fully open source (repository link below); anyone can review the source code and build it independently.\r\n" +
                "If you have security concerns about the binary, inspect the code and compile from source yourself instead of trusting any pre-built package.");
            Add("about.links", "项目链接（点击可在浏览器中打开）", "Project links (click to open in browser)");
            Add("about.link.toolRepo", "本工具 GitHub 仓库", "Tool GitHub repository");
            Add("about.link.upstream", "上游项目 DotNet.NemesIIS.Hot.Fix（MIT 来源）", "Upstream DotNet.NemesIIS.Hot.Fix (MIT origin)");
            Add("about.link.utilRepo", "Wangcaisoft.DotNet.Util GitHub", "Wangcaisoft.DotNet.Util GitHub");
            Add("about.link.utilNuget", "Wangcaisoft.DotNet.Util NuGet", "Wangcaisoft.DotNet.Util NuGet");
            Add("about.link.newlifeCore", "NewLife.Core（版本号方案参考）NuGet", "NewLife.Core (versioning reference) NuGet");
            Add("about.link.msrc", "微软 CVE-2026-142748 安全公告", "Microsoft CVE-2026-142748 security advisory");
            Add("about.link.releaseNotes", "微软 2026-12-08 .NET Framework 更新说明", "Microsoft 2026-12-08 .NET Framework update notes");
            Add("about.iconsrc", "程序图标为本工具自绘的多尺寸 ICO（盾牌+对勾），由 tools/gen-icon.ps1 生成并嵌入本程序。", "The app icon is a self-drawn multi-size ICO (shield + check) generated by tools/gen-icon.ps1 and embedded in this tool.");
            Add("about.footer", "仅用于授权范围内的安全加固。", "For authorized security hardening only.");

            // ---------- UI 消息与对话框 ----------
            Add("msg.selectPlan", "请先选择一个修复方案。", "Please select a fix plan first.");
            Add("msg.scanDoneLog", "检测完成：", "Scan complete: ");
            Add("msg.foundVulnerable", "发现受影响的 .NET 分支", "Affected .NET branches found");
            Add("msg.noVulnerable", "未发现受影响分支", "No affected branch found");
            Add("msg.error", "错误", "Error");
            Add("msg.hint", "提示", "Information");
            Add("msg.host", "主机: ", "Host: ");
            Add("msg.os", "操作系统: ", "OS: ");
            Add("msg.profileReason", "画像依据: ", "Profile basis: ");
            Add("ui.profileUncertain", "⚠ 系统画像不确定：已按最严格基线判定，请核对实际 Windows 版本。", "⚠ OS profile uncertain: the strictest baseline was applied; verify the actual Windows version.");
            Add("ui.osUnsupported", "⚠ 该 Windows 版本已停止支持，官方本次更新无对应补丁，建议升级系统。", "⚠ This Windows version is out of support; no matching update is available. Upgrade the OS.");
            Add("msg.noOfficialFix", "该操作系统已停止支持，本次官方更新不提供对应补丁，无法自动修复。", "This OS is out of support; the official update provides no matching package, so automatic repair is unavailable.");
            Add("msg.iis", "IIS: ", "IIS: ");
            Add("msg.aspnet", " · ASP.NET: ", " · ASP.NET: ");
            Add("msg.w3svc", " · W3SVC: ", " · W3SVC: ");
            Add("ui.yes", "已安装", "Installed");
            Add("ui.no", "未安装", "Not installed");
            Add("ui.registered", "已注册", "Registered");
            Add("ui.unregistered", "未注册", "Not registered");
            Add("text.unreadable", "<读取失败>", "<unreadable>");
            Add("text.none", "<无>", "<none>");
            Add("text.yes", "是", "Yes");
            Add("text.no", "否", "No");
            Add("msg.openPageLog", "已打开官方页面: ", "Opened official page: ");
            Add("msg.browserFail", "无法打开浏览器: ", "Could not open browser: ");
            Add("dlg.package.title", "选择从微软官方下载的补丁包", "Select a package downloaded from Microsoft");
            Add("dlg.package.filter", "更新包 (*.msu;*.exe)|*.msu;*.exe|所有文件 (*.*)|*.*", "Update packages (*.msu;*.exe)|*.msu;*.exe|All files (*.*)|*.*");
            Add("msg.packageSelected", "已选择本地补丁包: ", "Selected local package: ");
            Add("msg.offlineNeedPackage", "离线模式下请先选择本地补丁包。\n可在「修复方案」页点「复制下载链接」，用别的设备下载好 .msu 后再拷回来导入。", "Select a local package first in offline mode.\nUse \"Copy download links\" on the Repair Plan tab to fetch the .msu on another device, then copy it back and import it.");
            Add("ui.plan.localTag", "本地包", "local");
            Add("msg.offlineLocalFound", "已匹配到本地离线补丁包：", "Matched local offline packages: ");
            Add("msg.offlineLocalFoundTail", " 个（目录：", " (directory: ");
            Add("msg.offlinePatchDir", "离线补丁目录（放入 KBxxxxxxx.msu 即自动匹配）：", "Offline patch directory (drop KBxxxxxxx.msu here for auto match): ");
            Add("msg.offlineHowTo", "把对应 KB 的 .msu 放进下面的目录，或点「选择本地补丁包」手动指定后再执行修复：",
                "Put the matching .msu into the directory below, or pick it manually with Select local package, then repair again:");
            Add("msg.offlineNoLocal", "没有可用的本地补丁包，已跳过：", "No usable local package, skipped: ");
            Add("msg.offlineUseLocal", "使用本地补丁包：", "Using local package: ");
            Add("ui.button.copyLinks", "复制下载链接", "Copy download links");
            Add("msg.copyLinksNoKb", "该操作系统已停止支持，微软不提供对应官方补丁链接。", "This OS is out of support; Microsoft provides no matching official patch link.");
            Add("msg.copyLinksNotes", "更新说明：", "Release notes: ");
            Add("msg.copyLinksPage", "官方页面：", "Official page: ");
            Add("msg.copyLinksCatalog", "更新目录：", "Update Catalog: ");
            Add("msg.copyLinksFile", "建议文件名：", "Suggested file name: ");
            Add("msg.copyLinksOk", "已复制补丁下载链接，共方案数：", "Copied patch download links, plans: ");
            Add("msg.copyLinksFail", "复制失败: ", "Copy failed: ");
            Add("msg.onlineNeedUrl",
                "在线下载模式需要补丁包的官方直接下载地址（从微软更新目录复制下载链接）。\n\n" +
                "如果没有直链，建议使用【① Windows Update 一键安装】或先打开官方页面手动下载后改用离线导入。\n\n" +
                "点击“确定”打开官方下载页面。",
                "Online mode requires an official direct download URL for the package (copy it from the Microsoft Update Catalog).\n\n" +
                "Without a direct URL, use One-click Windows Update install, or download manually from the official page and switch to offline import.\n\n" +
                "Click OK to open the official download page.");
            Add("dlg.getUrl", "获取下载地址", "Get download URL");
            Add("msg.needElevate",
                "安装补丁需要管理员权限。点击“确定”将以管理员身份重新启动本工具。\n（UAC 提示时请允许，然后重新选择方案与本流程）",
                "Installing an update requires administrator rights. Click OK to restart this tool as Administrator.\n(Allow the UAC prompt, then select the plan and repeat the steps.)");
            Add("dlg.elevate", "需要提权", "Elevation required");
            Add("msg.fixException", "修复过程异常: ", "Fix process error: ");
            Add("msg.fixDone", "修复流程结束。", "Fix workflow finished.");
            Add("msg.reverifyAsk", "修复流程已结束，是否立即重新检测以复验？", "The fix workflow finished. Rescan now to verify?");
            Add("dlg.reverify", "复验", "Verification");
            Add("progress.wuaSearch", "正在通过 Windows Update 搜索 KB", "Searching Windows Update for KB");
            Add("msg.wuaSearchHint", "WUA 搜索提示: ", "WUA search note: ");
            Add("msg.wuaFound", "WUA 找到 ", "WUA found ");
            Add("msg.wuaFoundSuffix", " 个匹配更新", " matching updates");
            Add("progress.wuaInstall", "正在下载并安装更新...", "Downloading and installing the update...");
            Add("msg.restartNeeded", "注意：需要重启服务器（或至少重启 IIS）后修复才会生效。", "Note: restart the server (or at least IIS) for the fix to take effect.");
        Add("msg.restartBeforeVerify", "补丁已安装，但 .NET Framework 累积更新需要重启计算机后才能生效（仅重启 IIS 服务不够）。本次不再自动复验；重启后请再点「重新检测」进行复验。", "The patch is installed, but a .NET Framework cumulative update takes effect only after the computer restarts (restarting IIS alone is not enough). Automatic verification is skipped; restart the computer and click Rescan to verify.");
        Add("progress.checkInstalled", "正在检查本机是否已安装补丁 ", "Checking if the patch is already installed: ");
        Add("msg.alreadyInstalled", "本机已安装补丁 ", "Patch already installed on this machine: ");
        Add("msg.alreadyInstalledTail", "，无需重复安装；如尚未重启，需重启计算机后补丁才会生效。", ". No need to reinstall; if the computer has not been restarted yet, restart it for the patch to take effect.");
        Add("msg.restartNowAsk", "补丁已安装完成，需要重启计算机才能生效（仅重启 IIS 服务不够）。是否立即重启计算机？\r\n\r\n选「否」可稍后手动重启，重启后再点「重新检测」进行复验。", "The patch is installed and needs a computer restart to take effect (restarting IIS alone is not enough). Restart the computer now?\r\n\r\nChoose No to restart later, then click Rescan to verify.");
        Add("msg.rebooting", "已发起重启：系统将在 10 秒后重启。", "Restart initiated: the system will restart in 10 seconds.");
        Add("msg.rebootManual", "已选择稍后手动重启：请自行重启计算机后再点「重新检测」复验。", "Restart postponed: restart the computer manually, then click Rescan to verify.");
            Add("progress.done", "完成", "Done");
            Add("progress.acquire", "正在获取补丁包...", "Acquiring the update package...");
            Add("progress.verifySig", "正在校验微软数字签名...", "Verifying the Microsoft digital signature...");
            Add("msg.sigPrefix", "签名校验: ", "Signature: ");
            Add("msg.signer", " 签名者=", " Signer=");
            Add("msg.sigAborted", "签名校验未通过，出于安全考虑已中止安装。", "Signature verification failed; installation aborted for safety.");
            Add("progress.installSilent", "正在静默安装补丁（可能弹出 UAC）...", "Silently installing the update (UAC may appear)...");
            Add("progress.waitVerify", "安装完成，等待复验...", "Installation finished; awaiting verification...");
            Add("msg.elevateFail", "无法以管理员身份启动: ", "Could not start as Administrator: ");
            Add("msg.scanFirst", "请先执行检测。", "Please run a scan first.");
            Add("dlg.export.title", "导出检测报告", "Export scan report");
            Add("dlg.export.filter", "文本文件 (*.txt)|*.txt", "Text files (*.txt)|*.txt");
            Add("dlg.export.prefix", "CVE-2026-142748-scan-report-", "CVE-2026-142748-scan-report-");
            Add("msg.exported", "报告已导出: ", "Report exported: ");
            Add("msg.exportFail", "导出失败: ", "Export failed: ");

            // ---------- 报告与风险 ----------
            Add("report.title", "CVE-2026-142748 漏洞检测报告", "CVE-2026-142748 Scan Report");
            Add("report.host", "主机: ", "Host: ");
            Add("report.time", "扫描时间(UTC): ", "Scan time (UTC): ");
            Add("report.section.os", "【操作系统】", "[Operating System]");
            Add("report.profileReason", "  画像依据: ", "  Profile basis: ");
            Add("report.profileUncertain", "  ⚠ 系统画像不确定：已按最严格基线判定。请核对实际 Windows 版本（尤其 26H1/26H2），避免误判。", "  ⚠ OS profile uncertain: the strictest baseline was applied. Verify the actual Windows version (especially 26H1/26H2) to avoid misjudgment.");
            Add("report.osUnsupported", "  ⚠ 该 Windows 版本已停止支持，微软 2026-12-08 更新未提供对应补丁；建议升级到受支持版本。", "  ⚠ This Windows version is out of support and has no update in the 2026-12-08 release; upgrade to a supported version.");
            Add("report.section.iis", "【IIS / ASP.NET】", "[IIS / ASP.NET]");
            Add("report.iisInstalled", "  IIS 安装: ", "  IIS installed: ");
            Add("report.aspRegistered", "  ASP.NET 注册: ", "  ASP.NET registered: ");
            Add("report.w3svc", "  W3SVC 状态: ", "  W3SVC status: ");
            Add("report.section.framework", "【.NET Framework 检测结果】", "[.NET Framework Results]");
            Add("report.noFramework", "  未检测到受影响范围内的 .NET Framework (3.5 / 4.6.2+)。", "  No .NET Framework in the affected range (3.5 / 4.6.2+) detected.");
            Add("report.fileVersion", "      文件版本: ", "      File version: ");
            Add("report.registryRelease", "      注册表Release: ", "      Registry Release: ");
            Add("report.registryVersion", "  注册表Version: ", "  Registry Version: ");
            Add("report.required", "      修复基线: ", "      Fixed baseline: ");
            Add("report.verdict", "      判定: ", "      Verdict: ");
            Add("report.section.conclusion", "【总体结论】", "[Overall Conclusion]");
            Add("report.vulnerable", "  检测到受漏洞影响的 .NET Framework 分支，请尽快安装对应安全更新并重启。", "  Affected .NET Framework branches detected. Install the matching security updates and restart as soon as possible.");
            Add("report.safe", "  未检测到受漏洞影响的分支。", "  No affected branch detected.");
            Add("report.note", "说明：以 System.Web.dll 文件版本为判定依据，注册表 Version 仅作参考。", "Note: the file version of System.Web.dll is the basis for judgment; the registry Version value is informational only.");
            Add("risk.safe", "安全", "Patched");
            Add("risk.vulnerable", "受影响", "Vulnerable");
            Add("risk.unknown", "无法判定", "Unknown");
            Add("risk.notInstalled", "未安装", "Not installed");

            // ---------- OS / IIS / 框架检测 ----------
            Add("os.dv26H2", " 判定为 26H2（4.8.1 阈值特殊）", " resolved as 26H2 (special 4.8.1 threshold)");
            Add("os.dv26H1", " 判定为 26H1", " resolved as 26H1");
            Add("os.server.ge26100", "Server 构建号 >= 26100", "Server build >= 26100");
            Add("os.server.20348", "Server 构建号 20348 段", "Server build 20348 range");
            Add("os.server.17763", "Server 构建号 17763 段", "Server build 17763 range");
            Add("os.server.14393", "Server 构建号 14393 段", "Server build 14393 range");
            Add("os.server.unknown", "无法识别的 Server 构建号 ", "Unrecognized Server build ");
            Add("os.ge28000", "构建号 >= 28000（26H1/26H2 段）", "Build >= 28000 (26H1/26H2 range)");
            Add("os.dv24H2", " 判定为 24H2/25H2（与 Server 2025 共用阈值）", " resolved as 24H2/25H2 (shares threshold with Server 2025)");
            Add("os.dv23H2", " 判定为 23H2（官方本次更新未覆盖）", " resolved as 23H2 (not covered by this update)");
            Add("os.build11", "构建号判定为 Windows 11", "build indicates Windows 11");
            Add("os.build10", "构建号判定为 Windows 10", "build indicates Windows 10");
            Add("os.modernFallback", "构建号 ", "Build ");
            Add("os.conservative26H2", " 缺少版本标签，无法区分 26H1/26H2，已按更严格的 26H2 阈值判定（需人工核对）", " lacks a version label; cannot distinguish 26H1/26H2. Applied the stricter 26H2 baseline (manual verification advised)");
            Add("os.legacy", "构建号 ", "Build ");
            Add("os.legacyName", "已停止支持的旧版 Windows", "Unsupported legacy Windows");
            Add("os.eolTag", "已停止支持", "out of support");
            Add("os.26100", "构建号 26100 段", "Build 26100 range");
            Add("os.22631", "构建号 22631 段", "Build 22631 range");
            Add("os.22621", "构建号 22621 段", "Build 22621 range");
            Add("os.22000", "构建号 22000 段", "Build 22000 range");
            Add("os.19045", "构建号 19045 段", "Build 19045 range");
            Add("os.19041", "构建号 19041/19044 段", "Build 19041/19044 range");
            Add("os.17763", "构建号 17763 段", "Build 17763 range");
            Add("os.14393", "构建号 14393 段", "Build 14393 range");
            Add("os.unknownBuild", "无法识别的构建号 ", "Unrecognized build ");
            Add("os.unknown", "未识别操作系统", "Unrecognized operating system");
            Add("iis.unreadable", "无法读取", "Unavailable");
            Add("iis.detail.none", "未检测到 IIS，漏洞无 HTTP 暴露面（仍建议修复框架组件）。", "IIS not detected; no HTTP attack surface (updating the framework is still recommended).");
            Add("iis.detail.limited", "检测到 IIS 但未注册经典 ASP.NET，HTTP 暴露面有限。", "IIS detected but classic ASP.NET is not registered; limited HTTP exposure.");
            Add("iis.detail.exposed", "检测到 IIS 且已注册经典 ASP.NET，存在 HTTP 暴露面，应优先修复。", "IIS detected with classic ASP.NET registered; HTTP attack surface exists. Prioritize remediation.");
            Add("service.notFound", "不存在", "Not found");
            Add("service.enabled", "已启用(检测到 aspnet_filter.dll)", "Enabled (aspnet_filter.dll detected)");
            Add("service.disabled", "未检测到 ASP.NET ISAPI 过滤器", "ASP.NET ISAPI filter not detected");
            Add("service.unknown", "未知", "Unknown");
            Add("fw.noBaseline", "该分支在本 OS 上无对应修复基线数据。", "No fixed-baseline data for this branch on this OS.");
            Add("fw.fileReadFail", "无法读取 {0} 的文件版本，无法判定。", "Could not read the file version of {0}; verdict unavailable.");
            Add("fw.vulnerable", "文件版本 {0} 低于修复基线 {1}，受 CVE-2026-142748 影响。", "File version {0} is below the fixed baseline {1}; affected by CVE-2026-142748.");
            Add("fw.safe", "文件版本 {0} 达到修复基线 {1}。", "File version {0} meets the fixed baseline {1}.");
            Add("fw.badVersion", "版本格式异常: ", "Malformed version: ");

            // ---------- 补丁矩阵 ----------
            Add("patch.note.26h1", "26H1 上 .NET Framework 3.5 以完整产品更新 (KB5138063) 交付，替换既有版本。", "On 26H1, .NET Framework 3.5 ships as a full product update (KB5138063) that replaces the existing version.");
            Add("patch.note.26h2", "26H2 上 4.8.1 修复基线为 4.8.10011.0（不同于其它 OS 的 4.8.9366.0）。", "On 26H2 the 4.8.1 fixed baseline is 4.8.10011.0 (other OS versions use 4.8.9366.0).");
            Add("patch.note.unknown", "未识别的操作系统，无法确定 KB。请前往官方发布说明按 OS 手工选择更新。", "Unrecognized OS; KB cannot be determined. Consult the official release notes and select the update manually.");
            Add("patch.note.unsupported", "该 Windows 版本已停止支持，本次官方更新不提供对应补丁，无法自动修复。请升级到受支持的版本（如 Windows 11 24H2/25H2 或 Server 2022/2025）后再运行本工具。", "This Windows version is out of support; the official update provides no matching package, so automatic repair is unavailable. Upgrade to a supported version (e.g. Windows 11 24H2/25H2 or Server 2022/2025), then run this tool again.");
            Add("patch.val.missingBaseline", "缺失修复基线: OS={0} Branch={1}", "Missing fixed baseline: OS={0} Branch={1}");
            Add("patch.val.malformed", "修复基线格式非法: OS={0} Branch={1} Value={2}", "Malformed fixed baseline: OS={0} Branch={1} Value={2}");
            Add("patch.val.noPlan", "无法生成方案: OS={0} Branch={1}", "Could not build a plan: OS={0} Branch={1}");
            Add("patch.val.noKb", "方案缺失 KB: OS={0} Branch={1}", "Plan is missing KB: OS={0} Branch={1}");
            Add("patch.val.26h2", "26H2 的 4.8.1 阈值必须为 ", "The 26H2 4.8.1 threshold must be ");
            Add("patch.val.24h2", "24H2/25H2 的 4.8.1 阈值必须为 ", "The 24H2/25H2 4.8.1 threshold must be ");
            Add("patch.val.1607", "1607 的 3.5 阈值错误", "Wrong 3.5 threshold for 1607");
            Add("patch.val.1809", "1809 的 3.5 阈值错误", "Wrong 3.5 threshold for 1809");
            Add("patch.val.unsupportedHasKb", "已停服 OS 不应带 KB: OS={0} Branch={1}", "Out-of-support OS must not carry a KB: OS={0} Branch={1}");
            Add("patch.val.unsupportedNoNote", "已停服 OS 缺少升级提示: OS={0} Branch={1}", "Out-of-support OS is missing the upgrade note: OS={0} Branch={1}");
            Add("patch.val.conservative481", "保守基线的 4.8.1 阈值必须为 4.8.10011.0", "The conservative 4.8.1 baseline must be 4.8.10011.0");
            Add("patch.val.conservativeTooLow", "保守基线不得低于普通 OS 阈值", "The conservative baseline must not be lower than the normal OS threshold");

            // ---------- 版本 / 获取 / 签名 / 安装 ----------
            Add("version.badActual", "无法解析实际版本号: ", "Could not parse the actual version: ");
            Add("version.badRequired", "无法解析基线版本号: ", "Could not parse the baseline version: ");
            Add("version.badVersion", "无法解析版本号: ", "Could not parse the version: ");
            Add("http.emptyUrl", "下载 URL 为空", "Download URL is empty");
            Add("fix.local", "已从本地导入补丁包: ", "Imported package from local file: ");
            Add("fix.remote", "已下载补丁包: ", "Downloaded package: ");
            Add("fix.unknownSource", "无法识别的来源（既不是本地文件也不是 http(s) 地址）: ", "Unrecognized source (neither a local file nor an http(s) URL): ");
            Add("fix.acquireFail", "获取补丁包失败: ", "Failed to acquire the package: ");
            Add("sig.notFound", "文件不存在，无法校验签名。", "File does not exist; signature cannot be verified.");
            Add("sig.valid", " Authenticode 签名有效，文件未被篡改。", " Authenticode signature is valid and the file has not been tampered with.");
            Add("sig.invalid", "签名校验失败（WinVerifyTrust 错误码 ", "Signature verification failed (WinVerifyTrust error code ");
            Add("sig.invalidTail", "）。文件可能无有效签名或已被篡改，拒绝安装。", "). The file may be unsigned or tampered with; installation refused.");
            Add("sig.notMicrosoft", " 签名者不是 Microsoft（实际为：", " Signer is not Microsoft (actual: ");
            Add("sig.notMicrosoftTail", "），拒绝安装。", "); installation refused.");
            Add("sig.noName", " 无法读取签名者名称，请确认包来源为微软官方。", " Could not read the signer name; confirm the package came from Microsoft.");
            Add("install.notFound", "补丁文件不存在: ", "Package file does not exist: ");
            Add("install.unsupported", "不支持的补丁文件类型: ", "Unsupported package type: ");
            Add("install.startFail", "无法启动安装进程: ", "Could not start the installer process: ");
            Add("install.uacCancel", "用户取消了管理员授权（UAC），未安装。", "The user cancelled administrator authorization (UAC); nothing was installed.");
            Add("install.success", "更新安装成功。", "Update installed successfully.");
            Add("install.restart", "更新安装成功，但需要重启才能使修复生效。", "Update installed successfully; a restart is required for the fix to take effect.");
            Add("install.fail", "安装失败，退出码 {0}。{1}", "Installation failed, exit code {0}. {1}");

            // ---------- Windows Update (WUA) ----------
            Add("wua.connecting", "正在连接 Windows Update 搜索更新 ", "Connecting to Windows Update to search for ");
            Add("wua.notFound", "Windows Update 未找到适用于本机的 KB", "Windows Update found no applicable update for KB");
            Add("wua.notFoundTail", "。可能原因：更新不适用、已安装、或服务器使用 WSUS 且该更新未审批。可改用离线导入补丁包。", ". Possible reasons: not applicable, already installed, or a WSUS-managed server where the update is not approved. You can import a package offline instead.");
            Add("wua.found", "找到 ", "Found ");
            Add("wua.foundTail", " 个匹配更新，正在下载...", " matching updates; downloading...");
            Add("wua.success", " 安装成功，无需重启。", " installed successfully; no restart required.");
            Add("wua.restart", " 安装成功，需要重启。", " installed successfully; a restart is required.");
            Add("wua.fail", " 安装失败（WUA ResultCode=2）。", " installation failed (WUA ResultCode=2).");
            Add("wua.abort", " 安装被中止（WUA ResultCode=3）。", " installation was aborted (WUA ResultCode=3).");
            Add("wua.unknown", " 安装返回未知结果码 ", " installation returned an unknown result code ");
            Add("wua.unknownTail", "。", ".");
            Add("wua.comFail", "Windows Update 安装失败: ", "Windows Update installation failed: ");
            Add("wua.exception", "Windows Update 安装异常: ", "Windows Update installation error: ");
        }
    }
}


