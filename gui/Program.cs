using WebGuard.Core;

namespace WebGuard.Manager;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        Application.SetHighDpiMode(HighDpiMode.SystemAware);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        if (args.Any(a => a.Equals("--smoke-test", StringComparison.OrdinalIgnoreCase)))
        {
            using var form = new MainForm(loadLiveData: true);
            form.CreateControl();
            if (!form.HasLoadedDonateQr || form.PageCount != 8)
            {
                Console.Error.WriteLine($"[FAIL] MainForm smoke test invalid state: Pages={form.PageCount}, QR={form.HasLoadedDonateQr}");
                return 1;
            }

            var dummyCfg = new WebGuardConfig();
            using (var onboard = new LoginDialog(LoginDialogMode.FirstRunOnboarding, dummyCfg))
            {
                onboard.CreateControl();
            }
            using (var unlock = new LoginDialog(LoginDialogMode.Unlock, dummyCfg))
            {
                unlock.CreateControl();
            }
            using (var createUser = new CreateStandardUserDialog())
            {
                createUser.CreateControl();
            }

            Console.WriteLine($"[PASS] MainForm smoke test OK (Pages={form.PageCount}, DonateQR=Loaded, Dialogs=Verified)");
            return 0;
        }

        if (!SecurityAcl.IsAdministrator())
        {
            MessageBox.Show(
                "Safechild (WebGuard Manager) bắt buộc phải chạy với quyền Administrator (UAC).\nVui lòng nhấn chuột phải -> Run as administrator.",
                "Yêu cầu quyền Administrator",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return 5;
        }

        try
        {
            var cfg = WebGuardConfig.LoadOrCreate(hardenAcl: true);
            if (PasswordProtection.IsPasswordSet(cfg.AdminPasswordHash))
            {
                using var dlg = new LoginDialog(LoginDialogMode.Unlock, cfg);
                if (dlg.ShowDialog() != DialogResult.OK)
                {
                    return 0;
                }
            }
            else if (!cfg.PasswordOnboardingDismissed)
            {
                using var onboard = new LoginDialog(LoginDialogMode.FirstRunOnboarding, cfg);
                if (onboard.ShowDialog() != DialogResult.OK)
                {
                    return 0;
                }
            }
        }
        catch
        {
            // Proceed to MainForm if config cannot be read; MainForm loads safe defaults
        }

        Application.Run(new MainForm(loadLiveData: true));
        return 0;
    }
}
