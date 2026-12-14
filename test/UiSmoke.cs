using System;
using System.Windows.Forms;
using DotNet.NemesIIS.Hot.Fix.UI;

internal static class UiSmoke
{
    [STAThread]
    private static void Main()
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Application.EnableVisualStyles();
        try
        {
            var f = new MainForm();
            Console.WriteLine("[OK] MainForm constructed, tabs=" + f.Controls.Count);
            var p = new HostScanPanel { Width = 900, Height = 600 };
            Console.WriteLine("[OK] HostScanPanel constructed");
            f.Show();
            Application.DoEvents();
            System.Threading.Thread.Sleep(1500);
            Application.DoEvents();
            Console.WriteLine("[OK] shown, visible=" + f.Visible + " title=" + f.Text);
            f.Close();
        }
        catch (Exception ex)
        {
            Console.WriteLine("[FAIL] " + ex);
        }
    }
}
