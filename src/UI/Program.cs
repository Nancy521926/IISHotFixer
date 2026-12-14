using System;
using System.Windows.Forms;

namespace DotNet.NemesIIS.Hot.Fix.UI
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string[] args = Environment.GetCommandLineArgs();
            if (args.Length > 1 && args[1] == "--lang=en")
                DotNet.NemesIIS.Hot.Fix.Core.L.Language = DotNet.NemesIIS.Hot.Fix.Core.AppLanguage.English;
            else if (args.Length > 1 && args[1] == "--lang=zh")
                DotNet.NemesIIS.Hot.Fix.Core.L.Language = DotNet.NemesIIS.Hot.Fix.Core.AppLanguage.Chinese;
            else
                DotNet.NemesIIS.Hot.Fix.Core.L.InitializeFromSystem();
            Application.Run(new MainForm());
        }
    }
}
