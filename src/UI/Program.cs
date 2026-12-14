using System;
using System.Windows.Forms;

namespace IISHotFixer.UI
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
                IISHotFixer.Core.L.Language = IISHotFixer.Core.AppLanguage.English;
            else if (args.Length > 1 && args[1] == "--lang=zh")
                IISHotFixer.Core.L.Language = IISHotFixer.Core.AppLanguage.Chinese;
            else
                IISHotFixer.Core.L.InitializeFromSystem();
            Application.Run(new MainForm());
        }
    }
}
