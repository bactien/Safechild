using System.Drawing;
using WebGuard.Core;
using WebGuard.SystemInfo;

namespace WebGuard.Manager;

/// <summary>
/// Creates a local Windows Standard User account (BUILTIN\Users) and pre-configures
/// a matching Safechild profile with the selected age preset.
/// </summary>
public sealed class CreateStandardUserDialog : Form
{
    private readonly TextBox _txtUsername;
    private readonly TextBox _txtDisplayName;
    private readonly TextBox _txtPassword;
    private readonly TextBox _txtConfirm;
    private readonly ComboBox _cboPreset;
    private readonly Label _lblError;

    public LocalUserInfo? CreatedUser { get; private set; }
    public ChildProfile? CreatedProfile { get; private set; }

    public CreateStandardUserDialog()
    {
        Text = "Tạo tài khoản Standard User cho con";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        BackColor = ModernTheme.CanvasBg;
        ForeColor = ModernTheme.TextPrimary;
        Font = new Font("Segoe UI", 9.5F);
        Size = new Size(460, 420);
        WindowDwmHelper.ApplyModernChrome(this);

        var root = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 10,
            Padding = new Padding(18)
        };

        root.Controls.Add(new Label
        {
            Text = "Tạo tài khoản Windows thường (không có quyền Admin) + gắn sẵn Hồ sơ Safechild:",
            ForeColor = ModernTheme.TextMuted,
            AutoSize = true,
            MaximumSize = new Size(405, 0),
            Margin = new Padding(0, 0, 0, 10)
        }, 0, 0);

        root.Controls.Add(new Label { Text = "Tên đăng nhập Windows (viết liền không dấu, VD: be_an):", AutoSize = true }, 0, 1);
        _txtUsername = new TextBox { Dock = DockStyle.Top, PlaceholderText = "be_an" };
        root.Controls.Add(_txtUsername, 0, 2);

        root.Controls.Add(new Label { Text = "Tên hiển thị Hồ sơ (VD: Bé An):", AutoSize = true, Margin = new Padding(0, 8, 0, 0) }, 0, 3);
        _txtDisplayName = new TextBox { Dock = DockStyle.Top, PlaceholderText = "Bé An" };
        _txtUsername.TextChanged += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(_txtDisplayName.Text))
            {
                _txtDisplayName.PlaceholderText = _txtUsername.Text;
            }
        };
        root.Controls.Add(_txtDisplayName, 0, 4);

        var pwGrid = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 2, RowCount = 2, AutoSize = true, Margin = new Padding(0, 8, 0, 0) };
        pwGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        pwGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        pwGrid.Controls.Add(new Label { Text = "Mật khẩu Windows:", AutoSize = true }, 0, 0);
        pwGrid.Controls.Add(new Label { Text = "Nhập lại mật khẩu:", AutoSize = true }, 1, 0);
        _txtPassword = new TextBox { Dock = DockStyle.Fill, UseSystemPasswordChar = true, Margin = new Padding(0, 2, 6, 0) };
        _txtConfirm = new TextBox { Dock = DockStyle.Fill, UseSystemPasswordChar = true, Margin = new Padding(6, 2, 0, 0) };
        pwGrid.Controls.Add(_txtPassword, 0, 1);
        pwGrid.Controls.Add(_txtConfirm, 1, 1);
        root.Controls.Add(pwGrid, 0, 5);

        root.Controls.Add(new Label { Text = "Mẫu cấu hình theo độ tuổi:", AutoSize = true, Margin = new Padding(0, 8, 0, 2) }, 0, 6);
        _cboPreset = new ComboBox { Dock = DockStyle.Top, DropDownStyle = ComboBoxStyle.DropDownList };
        foreach (var opt in AgePresetHelper.Options)
        {
            _cboPreset.Items.Add(opt);
        }
        _cboPreset.SelectedIndex = 1; // MiddleSchool default
        root.Controls.Add(_cboPreset, 0, 7);

        _lblError = new Label
        {
            Text = string.Empty,
            ForeColor = ModernTheme.Danger,
            AutoSize = true,
            MaximumSize = new Size(405, 0),
            Margin = new Padding(0, 8, 0, 6)
        };
        root.Controls.Add(_lblError, 0, 8);

        var btns = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Bottom, AutoSize = true };
        var btnCreate = new ModernButton
        {
            Text = "Tạo tài khoản & Hồ sơ",
            Variant = ModernButtonVariant.Primary
        };
        btnCreate.Click += (_, _) => OnCreate();

        var btnCancel = new ModernButton
        {
            Text = "Hủy",
            DialogResult = DialogResult.Cancel,
            Variant = ModernButtonVariant.Secondary,
            Margin = new Padding(0, 0, 8, 0)
        };

        btns.Controls.Add(btnCreate);
        btns.Controls.Add(btnCancel);
        root.Controls.Add(btns, 0, 9);

        AcceptButton = btnCreate;
        CancelButton = btnCancel;
        Controls.Add(root);
    }

    private void OnCreate()
    {
        string user = _txtUsername.Text.Trim();
        string pw = _txtPassword.Text;
        string confirm = _txtConfirm.Text;

        if (string.IsNullOrWhiteSpace(user))
        {
            _lblError.Text = "Vui lòng nhập tên đăng nhập Windows.";
            return;
        }

        if (!string.Equals(pw, confirm, StringComparison.Ordinal))
        {
            _lblError.Text = "Mật khẩu xác nhận không khớp.";
            return;
        }

        try
        {
            var created = UserResolver.CreateStandardLocalUser(user, pw);
            string display = string.IsNullOrWhiteSpace(_txtDisplayName.Text) ? created.Username : _txtDisplayName.Text.Trim();
            string presetKey = (_cboPreset.SelectedItem as AgePresetHelper.PresetOption)?.Key ?? AgePresetHelper.MiddleSchool;

            var profile = new ChildProfile
            {
                DisplayName = display,
                Username = created.Username,
                TargetSid = created.Sid,
                Enabled = true,
                IncludeGlobalDomains = true
            };
            AgePresetHelper.ApplyPreset(profile, presetKey);

            CreatedUser = created;
            CreatedProfile = profile;
            DialogResult = DialogResult.OK;
            Close();
        }
        catch (Exception ex)
        {
            _lblError.Text = ex.Message;
        }
    }
}
