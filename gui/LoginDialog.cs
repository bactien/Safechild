using System.Drawing;
using WebGuard.Core;

namespace WebGuard.Manager;

public enum LoginDialogMode
{
    FirstRunOnboarding,
    Unlock
}

/// <summary>
/// Modern startup security dialog supporting First-Run Onboarding (create password or UAC-only)
/// and Unlock login (eye toggle, 5-attempt / 30s lockout, and UAC CLI forgot-password guidance).
/// </summary>
public sealed class LoginDialog : Form
{
    private const int MaxFailedAttempts = 5;
    private const int LockoutSeconds = 30;

    private readonly LoginDialogMode _mode;
    private readonly WebGuardConfig _config;

    private TextBox _txtPassword = null!;
    private TextBox _txtConfirm = null!;
    private Button _btnToggleEye = null!;
    private Button _btnPrimary = null!;
    private Label _lblStatus = null!;
    private Label _lblStrength = null!;

    private int _failedAttempts;
    private int _lockSecondsLeft;
    private readonly System.Windows.Forms.Timer _lockTimer;

    public LoginDialog(LoginDialogMode mode, WebGuardConfig config)
    {
        _mode = mode;
        _config = config;

        Text = mode == LoginDialogMode.FirstRunOnboarding
            ? "Safechild — Thiết lập bảo mật lần đầu"
            : "Safechild — Đăng nhập quản trị";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = ModernTheme.CanvasBg;
        ForeColor = ModernTheme.TextPrimary;
        Font = new Font("Segoe UI", 9.5F);
        Size = new Size(460, mode == LoginDialogMode.FirstRunOnboarding ? 405 : 330);
        WindowDwmHelper.ApplyModernChrome(this, ModernTheme.SidebarBg, Color.White);

        _lockTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _lockTimer.Tick += (_, _) => OnLockoutTick();

        BuildUi();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _lockTimer.Stop();
            _lockTimer.Dispose();
        }
        base.Dispose(disposing);
    }

    private void BuildUi()
    {
        var root = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2
        };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        // Branded dark top banner
        var banner = new DoubleBufferedPanel
        {
            Dock = DockStyle.Top,
            BackColor = ModernTheme.SidebarBg,
            Padding = new Padding(18, 14, 18, 14),
            AutoSize = true
        };
        var bannerGrid = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, AutoSize = true, BackColor = ModernTheme.SidebarBg };
        bannerGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        bannerGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        if (BrandAssets.LogoPng != null)
        {
            bannerGrid.Controls.Add(new PictureBox
            {
                Image = BrandAssets.LogoPng,
                SizeMode = PictureBoxSizeMode.Zoom,
                Size = new Size(40, 40),
                Margin = new Padding(0, 2, 12, 0),
                BackColor = ModernTheme.SidebarBg
            }, 0, 0);
        }

        var bannerStack = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, BackColor = ModernTheme.SidebarBg };
        bannerStack.Controls.Add(new Label
        {
            Text = _mode == LoginDialogMode.FirstRunOnboarding ? "Chào mừng đến với Safechild" : "Mở khóa Safechild Manager",
            Font = new Font("Segoe UI", 13F, FontStyle.Bold),
            ForeColor = Color.White,
            AutoSize = true
        });
        bannerStack.Controls.Add(new Label
        {
            Text = _mode == LoginDialogMode.FirstRunOnboarding
                ? "Thiết lập mật khẩu riêng (ngoài UAC Windows) để ngăn trẻ tự ý mở cấu hình"
                : "Nhập mật khẩu quản trị Safechild để tiếp tục quản lý hệ thống",
            Font = new Font("Segoe UI", 8.75F),
            ForeColor = ModernTheme.SidebarText,
            AutoSize = true,
            MaximumSize = new Size(365, 0),
            Margin = new Padding(0, 4, 0, 0)
        });
        bannerGrid.Controls.Add(bannerStack, 1, 0);
        banner.Controls.Add(bannerGrid);

        var body = new DoubleBufferedPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(20, 16, 20, 14)
        };

        var stack = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = _mode == LoginDialogMode.FirstRunOnboarding ? 7 : 5
        };

        int rowIdx = 0;
        stack.Controls.Add(new Label
        {
            Text = _mode == LoginDialogMode.FirstRunOnboarding ? "Mật khẩu quản trị mới:" : "Mật khẩu quản trị:",
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 4)
        }, 0, rowIdx++);

        var pwRow = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 2, AutoSize = true };
        pwRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        pwRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _txtPassword = new TextBox
        {
            Dock = DockStyle.Fill,
            UseSystemPasswordChar = true,
            PlaceholderText = "Nhập mật khẩu..."
        };
        _txtPassword.TextChanged += (_, _) => UpdateStrengthIndicator();

        _btnToggleEye = new ModernButton
        {
            Text = "Hiện",
            Variant = ModernButtonVariant.Secondary,
            Margin = new Padding(6, 0, 0, 0)
        };
        _btnToggleEye.Click += (_, _) => TogglePasswordVisibility();

        pwRow.Controls.Add(_txtPassword, 0, 0);
        pwRow.Controls.Add(_btnToggleEye, 1, 0);
        stack.Controls.Add(pwRow, 0, rowIdx++);

        if (_mode == LoginDialogMode.FirstRunOnboarding)
        {
            _lblStrength = new Label
            {
                Text = "Độ mạnh: Chưa nhập (khuyên dùng từ 6 ký tự trở lên)",
                ForeColor = ModernTheme.TextMuted,
                Font = new Font("Segoe UI", 8.5F),
                AutoSize = true,
                Margin = new Padding(0, 4, 0, 8)
            };
            stack.Controls.Add(_lblStrength, 0, rowIdx++);

            stack.Controls.Add(new Label
            {
                Text = "Xác nhận lại mật khẩu:",
                AutoSize = true,
                Margin = new Padding(0, 0, 0, 4)
            }, 0, rowIdx++);

            _txtConfirm = new TextBox
            {
                Dock = DockStyle.Top,
                UseSystemPasswordChar = true,
                PlaceholderText = "Nhập lại mật khẩu giống ở trên..."
            };
            stack.Controls.Add(_txtConfirm, 0, rowIdx++);
        }

        _lblStatus = new Label
        {
            Text = string.Empty,
            ForeColor = ModernTheme.Danger,
            AutoSize = true,
            MaximumSize = new Size(400, 0),
            Margin = new Padding(0, 8, 0, 6)
        };
        stack.Controls.Add(_lblStatus, 0, rowIdx++);

        var actionRow = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Bottom,
            ColumnCount = 2,
            AutoSize = true,
            Margin = new Padding(0, 8, 0, 0)
        };
        actionRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        actionRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));

        if (_mode == LoginDialogMode.FirstRunOnboarding)
        {
            var btnSkip = new ModernButton
            {
                Text = "Bỏ qua — Chỉ dùng UAC",
                Variant = ModernButtonVariant.Secondary
            };
            btnSkip.Click += (_, _) => OnSkipOnboarding();

            _btnPrimary = CreatePrimaryButton("Đặt mật khẩu & Tiếp tục");
            _btnPrimary.Anchor = AnchorStyles.Right;
            _btnPrimary.Click += (_, _) => OnSaveInitialPassword();

            actionRow.Controls.Add(btnSkip, 0, 0);
            actionRow.Controls.Add(_btnPrimary, 1, 0);
        }
        else
        {
            var lnkForgot = new LinkLabel
            {
                Text = "Quên mật khẩu?",
                AutoSize = true,
                LinkColor = ModernTheme.Primary,
                Margin = new Padding(0, 8, 0, 0)
            };
            lnkForgot.Click += (_, _) => ShowForgotPasswordHelp();

            var rightBtns = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Dock = DockStyle.Fill };
            _btnPrimary = CreatePrimaryButton("Đăng nhập");
            _btnPrimary.Click += (_, _) => OnVerifyUnlock();

            var btnCancel = new ModernButton
            {
                Text = "Thoát",
                DialogResult = DialogResult.Cancel,
                Variant = ModernButtonVariant.Secondary,
                Margin = new Padding(0, 0, 8, 0)
            };

            rightBtns.Controls.Add(_btnPrimary);
            rightBtns.Controls.Add(btnCancel);

            actionRow.Controls.Add(lnkForgot, 0, 0);
            actionRow.Controls.Add(rightBtns, 1, 0);
            CancelButton = btnCancel;
        }

        AcceptButton = _btnPrimary;
        stack.Controls.Add(actionRow, 0, rowIdx);

        body.Controls.Add(stack);
        root.Controls.Add(banner, 0, 0);
        root.Controls.Add(body, 0, 1);
        Controls.Add(root);
    }

    private void TogglePasswordVisibility()
    {
        bool show = _txtPassword.UseSystemPasswordChar;
        _txtPassword.UseSystemPasswordChar = !show;
        if (_txtConfirm != null)
        {
            _txtConfirm.UseSystemPasswordChar = !show;
        }
        _btnToggleEye.Text = show ? "Ẩn" : "Hiện";
    }

    private void UpdateStrengthIndicator()
    {
        if (_mode != LoginDialogMode.FirstRunOnboarding || _lblStrength == null) return;
        string pw = _txtPassword.Text;
        if (pw.Length == 0)
        {
            _lblStrength.Text = "Độ mạnh: Chưa nhập (khuyên dùng từ 6 ký tự trở lên)";
            _lblStrength.ForeColor = ModernTheme.TextMuted;
            return;
        }

        int score = 0;
        if (pw.Length >= 6) score++;
        if (pw.Length >= 10) score++;
        if (pw.Any(char.IsDigit)) score++;
        if (pw.Any(char.IsUpper) && pw.Any(char.IsLower)) score++;
        if (pw.Any(ch => !char.IsLetterOrDigit(ch))) score++;

        if (score <= 2)
        {
            _lblStrength.Text = "Độ mạnh: Yếu — nên thêm chữ hoa, số hoặc >= 8 ký tự";
            _lblStrength.ForeColor = ModernTheme.Danger;
        }
        else if (score == 3)
        {
            _lblStrength.Text = "Độ mạnh: Trung bình";
            _lblStrength.ForeColor = ModernTheme.Warning;
        }
        else
        {
            _lblStrength.Text = "Độ mạnh: Mạnh ✓";
            _lblStrength.ForeColor = ModernTheme.Success;
        }
    }

    private void OnSaveInitialPassword()
    {
        string pw = _txtPassword.Text;
        string confirm = _txtConfirm.Text;

        if (pw.Length < 4)
        {
            _lblStatus.Text = "Mật khẩu nên có tối thiểu 4 ký tự.";
            return;
        }

        if (!string.Equals(pw, confirm, StringComparison.Ordinal))
        {
            _lblStatus.Text = "Mật khẩu xác nhận chưa khớp.";
            return;
        }

        try
        {
            _config.AdminPasswordHash = PasswordProtection.HashPassword(pw);
            _config.PasswordOnboardingDismissed = true;
            _config.Save(hardenAcl: true);
            DialogResult = DialogResult.OK;
            Close();
        }
        catch (Exception ex)
        {
            _lblStatus.Text = $"Không thể lưu mật khẩu: {ex.Message}";
        }
    }

    private void OnSkipOnboarding()
    {
        try
        {
            _config.PasswordOnboardingDismissed = true;
            _config.Save(hardenAcl: true);
        }
        catch
        {
            // Ignore save failures during skip; allow user into main window
        }

        DialogResult = DialogResult.OK;
        Close();
    }

    private void OnVerifyUnlock()
    {
        if (_lockSecondsLeft > 0)
        {
            return;
        }

        if (PasswordProtection.VerifyPassword(_txtPassword.Text, _config.AdminPasswordHash))
        {
            DialogResult = DialogResult.OK;
            Close();
            return;
        }

        _failedAttempts++;
        if (_failedAttempts >= MaxFailedAttempts)
        {
            _lockSecondsLeft = LockoutSeconds;
            _txtPassword.Enabled = false;
            _btnPrimary.Enabled = false;
            _lblStatus.Text = $"Nhập sai {MaxFailedAttempts} lần liên tiếp. Tạm khóa {_lockSecondsLeft} giây...";
            _lockTimer.Start();
            return;
        }

        int left = MaxFailedAttempts - _failedAttempts;
        _lblStatus.Text = $"Mật khẩu không đúng (còn {left} lần thử trước khi khóa 30s).";
        _txtPassword.SelectAll();
        _txtPassword.Focus();
    }

    private void OnLockoutTick()
    {
        _lockSecondsLeft--;
        if (_lockSecondsLeft <= 0)
        {
            _lockTimer.Stop();
            _failedAttempts = 0;
            _txtPassword.Enabled = true;
            _btnPrimary.Enabled = true;
            _txtPassword.Clear();
            _txtPassword.Focus();
            _lblStatus.Text = "Đã hết thời gian chờ, vui lòng nhập lại mật khẩu.";
            return;
        }

        _lblStatus.Text = $"Quá 5 lần sai — thử lại sau {_lockSecondsLeft} giây...";
    }

    private static void ShowForgotPasswordHelp()
    {
        MessageBox.Show(
            "Để khôi phục khi quên mật khẩu ứng dụng Safechild:\n\n" +
            "1. Mở PowerShell hoặc Command Prompt bằng quyền Administrator (Run as administrator).\n" +
            "2. Chạy lệnh:\n" +
            "   \"C:\\Program Files\\WebGuard\\WebGuard.exe\" password clear\n\n" +
            "(Standard User không có quyền UAC Admin nên không thể chạy lệnh này).",
            "Khôi phục mật khẩu bằng quyền UAC Admin",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
    }

    private static Button CreatePrimaryButton(string text)
    {
        return new ModernButton
        {
            Text = text,
            Variant = ModernButtonVariant.Primary
        };
    }
}

