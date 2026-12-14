using System;
using System.Security.Principal;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    public static class PrivilegeHelper
    {
        public static bool IsAdministrator()
        {
            try
            {
                WindowsIdentity identity = WindowsIdentity.GetCurrent();
                if (identity == null) return false;
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch (Exception) { return false; }
        }
    }
}
