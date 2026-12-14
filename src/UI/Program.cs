using System;
using System.Windows.Forms;

namespace NemesIIS.UI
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
                NemesIIS.Core.L.Language = NemesIIS.Core.AppLanguage.English;
            else if (args.Length > 1 && args[1] == "--lang=zh")
                NemesIIS.Core.L.Language = NemesIIS.Core.AppLanguage.Chinese;
            else
                NemesIIS.Core.L.InitializeFromSystem();
            Application.Run(new MainForm());
        }
    }
}
