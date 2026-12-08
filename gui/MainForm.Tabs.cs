using System.Diagnostics;
using System.Drawing;
using System.Reflection;
using System.Text;
using WebGuard.Apps;
using WebGuard.Core;
using WebGuard.Service;
using WebGuard.SystemInfo;

namespace WebGuard.Manager;

public sealed partial class MainForm
{
    private sealed record ProfileComboItem(string Label, ChildProfile? Profile)
    {
        public override string ToString() => Label;
    }

    // Page 2: Website
    private ComboBox _cboWebScope = null!;
    private TextBox _txtDomainInput = null!;
    private TextBox _txtAllowedDomainInput = null!;
    private TextBox _txtDomainSearch = null!;
    private DoubleBufferedListView _lvDomains = null!;
    private Label _lblDomainCount = null!;
    private readonly Dictionary<string, CheckBox> _presetChecks = new(StringComparer.OrdinalIgnoreCase);

    // Page 3: Applications
    private ComboBox _cboAppProfile = null!;
    private ComboBox _cboRunningProcesses = null!;
    private TextBox _txtAppName = null!;
    private TextBox _txtAppExe = null!;
    private ComboBox _cboAppGroup = null!;
    private NumericUpDown _numAppMinutes = null!;
    private ComboBox _cboAppAction = null!;
    private CheckBox _chkAppLocked = null!;
    private DoubleBufferedListView _lvApps = null!;

    // Page 4: Schedule
    private ComboBox _cboSchedProfile = null!;
    private CheckBox _chkSchedEnabled = null!;
    private DoubleBufferedListView _lvWeeklySchedule = null!;
    private ComboBox _cboWeekDay = null!;
    private NumericUpDown _numDayMaxMin = null!;
    private TextBox _txtDayWindows = null!;
    private DoubleBufferedListView _lvSpecialSchedules = null!;
    private TextBox _txtSpecName = null!;
    private DateTimePicker _dtSpecStart = null!;
    private DateTimePicker _dtSpecEnd = null!;
    private NumericUpDown _numSpecPriority = null!;
    private NumericUpDown _numSpecMaxMin = null!;
    private TextBox _txtSpecWindows = null!;

    // Page 5: Reports & Logs
    private DateTimePicker _dtReportFrom = null!;
    private DateTimePicker _dtReportTo = null!;
    private DoubleBufferedListView _lvReportSummary = null!;
    private RadioButton _rbLogBlocked = null!;
    private RadioButton _rbLogService = null!;
    private CheckBox _chkAutoRefreshLogs = null!;
    private TextBox _txtLogs = null!;

    // Page 6: Protection & System
    private TextBox _txtNewPassword = null!;
    private Label _lblPasswordStatus = null!;
    private ComboBox _cboDriveProfile = null!;
    private CheckedListBox _clbDataDrives = null!;
    private NumericUpDown _numProxyPort = null!;
    private TextBox _txtTcpPorts = null!;
    private TextBox _txtUdpPorts = null!;
    private CheckBox _chkBlockVpnPorts = null!;
    private Label _lblInstallInfo = null!;
    private ComboBox _cboTestUser = null!;
    private TextBox _txtTestDomain = null!;
    private TextBox _txtSelfTestOutput = null!;
    private Button _btnRunSelfTest = null!;
    private Button _btnRunUserTest = null!;

    // Page 7: Help & Donate
    private PictureBox _donateQrPicture = null!;
    private Label _lblCopyFeedback = null!;

    private Panel BuildDomainsPage()
    {
        var page = new DoubleBufferedPanel();
        var layout = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var scopeCard = CreateCardPanel();
        scopeCard.Dock = DockStyle.Top;
        scopeCard.AutoSize = true;
        scopeCard.Padding = new Padding(10);

        var scopeFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        scopeFlow.Controls.Add(new Label { Text = "Phạm vi chỉnh sửa:", AutoSize = true, Margin = new Padding(0, 6, 8, 0), Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) });
        _cboWebScope = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 240, Margin = new Padding(0, 2, 16, 0) };
        _cboWebScope.SelectedIndexChanged += (_, _) => LoadWebScopePresetsAndDomains();
        scopeFlow.Controls.Add(_cboWebScope);

        foreach (var preset in new[]
        {
            (DomainCategoryPresets.AntiDoH, "Chống DoH"),
            (DomainCategoryPresets.AntiVpn, "Chống VPN"),
            (DomainCategoryPresets.Social, "Mạng xã hội"),
            (DomainCategoryPresets.Video, "YouTube/TikTok"),
            (DomainCategoryPresets.Gaming, "Game Web")
        })
        {
            var chk = new CheckBox { Text = preset.Item2, AutoSize = true, Margin = new Padding(0, 5, 10, 0) };
            chk.CheckedChanged += (_, _) => OnPresetCheckboxChanged(preset.Item1, chk.Checked);
            _presetChecks[preset.Item1] = chk;
            scopeFlow.Controls.Add(chk);
        }
        scopeCard.Controls.Add(scopeFlow);

        var addCard = CreateCardPanel();
        addCard.Dock = DockStyle.Top;
        addCard.AutoSize = true;
        addCard.Margin = new Padding(0, 8, 0, 0);
        addCard.Padding = new Padding(10);

        var addStack = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, RowCount = 2, AutoSize = true };
        addStack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        addStack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        addStack.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _txtDomainInput = new TextBox { Dock = DockStyle.Fill, PlaceholderText = "Nhập web chặn (VD: facebook.com, tiktok.com)..." };
        _txtAllowedDomainInput = new TextBox { Dock = DockStyle.Fill, PlaceholderText = "Web ngoại lệ cho riêng hồ sơ (Allowed)..." };
        var btnAdd = CreateButton("+ Thêm", ModernTheme.Primary, Color.White);
        btnAdd.Click += (_, _) => AddDomainsFromInputs();

        var presetQuick = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 6, 0, 0) };
        foreach (string p in new[] { "facebook.com", "tiktok.com", "youtube.com", "roblox.com", "shopee.vn" })
        {
            var b = CreateOutlineButton($"+ {p}");
            b.Click += (_, _) => AddBlockedDomainsToScope(new[] { p });
            presetQuick.Controls.Add(b);
        }

        addStack.Controls.Add(_txtDomainInput, 0, 0);
        addStack.Controls.Add(_txtAllowedDomainInput, 1, 0);
        addStack.Controls.Add(btnAdd, 2, 0);
        addStack.Controls.Add(presetQuick, 0, 1);
        addStack.SetColumnSpan(presetQuick, 3);
        addCard.Controls.Add(addStack);

        var searchRow = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 2, AutoSize = true, Margin = new Padding(0, 8, 0, 4) };
        searchRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        searchRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _txtDomainSearch = new TextBox { Dock = DockStyle.Fill, PlaceholderText = "Tìm tên miền..." };
        _txtDomainSearch.TextChanged += (_, _) => RefreshDomainsList();
        _lblDomainCount = new Label { Text = "0 tên miền", ForeColor = ModernTheme.TextMuted, AutoSize = true, Margin = new Padding(10, 5, 0, 0) };
        searchRow.Controls.Add(_txtDomainSearch, 0, 0);
        searchRow.Controls.Add(_lblDomainCount, 1, 0);

        _lvDomains = new DoubleBufferedListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, BackColor = ModernTheme.CardBg };
        _lvDomains.Columns.Add("Tên miền", 280);
        _lvDomains.Columns.Add("Loại", 130);
        _lvDomains.Columns.Add("Phạm vi", 460);

        var bottomBar = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, Margin = new Padding(0, 8, 0, 0) };
        var btnRm = CreateOutlineButton("Xóa mục đã chọn");
        btnRm.Click += (_, _) => RemoveSelectedDomainsFromScope();
        var btnSave = CreateButton("Lưu & Áp dụng ngay", ModernTheme.Success, Color.White);
        btnSave.Click += (_, _) => SaveAndReloadWithToast("Đã lưu danh sách website và chống VPN/DoH.");
        bottomBar.Controls.Add(btnRm);
        bottomBar.Controls.Add(btnSave);

        layout.Controls.Add(scopeCard, 0, 0);
        layout.Controls.Add(addCard, 0, 1);
        layout.Controls.Add(searchRow, 0, 2);
        layout.Controls.Add(_lvDomains, 0, 3);
        layout.Controls.Add(bottomBar, 0, 4);
        page.Controls.Add(layout);
        return page;
    }

    private Panel BuildAppsPage()
    {
        var page = new DoubleBufferedPanel();
        var layout = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 0, 0, 6) };
        top.Controls.Add(new Label { Text = "Hồ sơ:", AutoSize = true, Margin = new Padding(0, 6, 6, 0), Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) });
        _cboAppProfile = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 230 };
        _cboAppProfile.SelectedIndexChanged += (_, _) => RefreshAppsTab();
        top.Controls.Add(_cboAppProfile);

        top.Controls.Add(new Label { Text = "App đang chạy:", AutoSize = true, Margin = new Padding(14, 6, 6, 0) });
        _cboRunningProcesses = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 240 };
        _cboRunningProcesses.SelectedIndexChanged += (_, _) =>
        {
            if (_cboRunningProcesses.SelectedItem is string exe && !string.IsNullOrEmpty(exe))
            {
                _txtAppExe.Text = exe;
                if (string.IsNullOrWhiteSpace(_txtAppName.Text))
                {
                    _txtAppName.Text = Path.GetFileNameWithoutExtension(exe);
                }
            }
        };
        var btnScanApps = CreateOutlineButton("Quét app đang chạy");
        btnScanApps.Click += (_, _) => PopulateRunningProcessesCombo();
        top.Controls.Add(_cboRunningProcesses);
        top.Controls.Add(btnScanApps);

        var formCard = CreateCardPanel();
        formCard.Dock = DockStyle.Top;
        formCard.AutoSize = true;
        formCard.Padding = new Padding(10);

        var row = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        row.Controls.Add(new Label { Text = "Tên:", AutoSize = true, Margin = new Padding(0, 6, 4, 0) });
        _txtAppName = new TextBox { Width = 120, PlaceholderText = "VD: Roblox" };
        row.Controls.Add(_txtAppName);

        row.Controls.Add(new Label { Text = "File .exe:", AutoSize = true, Margin = new Padding(8, 6, 4, 0) });
        _txtAppExe = new TextBox { Width = 160, PlaceholderText = "RobloxPlayerBeta.exe" };
        row.Controls.Add(_txtAppExe);

        row.Controls.Add(new Label { Text = "Nhóm:", AutoSize = true, Margin = new Padding(8, 6, 4, 0) });
        _cboAppGroup = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 95 };
        _cboAppGroup.Items.AddRange(new object[] { AppGroup.Game, AppGroup.Study, AppGroup.Creative, AppGroup.Other });
        _cboAppGroup.SelectedIndex = 0;
        row.Controls.Add(_cboAppGroup);

        row.Controls.Add(new Label { Text = "Phút/ngày:", AutoSize = true, Margin = new Padding(8, 6, 4, 0) });
        _numAppMinutes = new NumericUpDown { Minimum = 0, Maximum = 1440, Value = 60, Width = 60 };
        row.Controls.Add(_numAppMinutes);

        row.Controls.Add(new Label { Text = "Hết giờ:", AutoSize = true, Margin = new Padding(8, 6, 4, 0) });
        _cboAppAction = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 120 };
        _cboAppAction.Items.AddRange(new object[] { AppExpireAction.CountdownKill, AppExpireAction.Kill, AppExpireAction.Warn, AppExpireAction.BlockNetwork });
        _cboAppAction.SelectedIndex = 0;
        row.Controls.Add(_cboAppAction);

        _chkAppLocked = new CheckBox { Text = "Khóa hẳn", AutoSize = true, Margin = new Padding(8, 5, 8, 0) };
        row.Controls.Add(_chkAppLocked);

        var btnAddApp = CreateButton("+ Thêm App", ModernTheme.Primary, Color.White);
        btnAddApp.Click += (_, _) => AddAppRuleToSelectedProfile();
        row.Controls.Add(btnAddApp);
        formCard.Controls.Add(row);

        _lvApps = new DoubleBufferedListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, Margin = new Padding(0, 8, 0, 0), BackColor = ModernTheme.CardBg };
        _lvApps.Columns.Add("Tên ứng dụng", 180);
        _lvApps.Columns.Add("Nhóm", 100);
        _lvApps.Columns.Add("File .exe nhận diện", 260);
        _lvApps.Columns.Add("Giới hạn/ngày", 110);
        _lvApps.Columns.Add("Trạng thái", 110);
        _lvApps.Columns.Add("Xử lý khi hết giờ", 140);

        var bot = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, Margin = new Padding(0, 8, 0, 0) };
        var btnDelApp = CreateOutlineButton("Xóa quy tắc đã chọn");
        btnDelApp.Click += (_, _) => DeleteSelectedAppRule();
        var btnSaveApp = CreateButton("Lưu & Áp dụng ngay", ModernTheme.Success, Color.White);
        btnSaveApp.Click += (_, _) => SaveAndReloadWithToast("Đã lưu quy tắc ứng dụng .exe.");
        bot.Controls.Add(btnDelApp);
        bot.Controls.Add(btnSaveApp);

        layout.Controls.Add(top, 0, 0);
        layout.Controls.Add(formCard, 0, 1);
        layout.Controls.Add(_lvApps, 0, 2);
        layout.Controls.Add(bot, 0, 3);
        page.Controls.Add(layout);
        return page;
    }

    private Panel BuildSchedulePage()
    {
        var page = new DoubleBufferedPanel();
        var layout = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 0, 0, 6) };
        top.Controls.Add(new Label { Text = "Hồ sơ:", AutoSize = true, Margin = new Padding(0, 6, 6, 0), Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) });
        _cboSchedProfile = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 240 };
        _cboSchedProfile.SelectedIndexChanged += (_, _) => RefreshScheduleTab();
        _chkSchedEnabled = new PillToggleSwitch { Text = "Bật giới hạn lịch trình theo ngày & khung giờ", Width = 360, Margin = new Padding(12, 2, 0, 0) };
        _chkSchedEnabled.CheckedChanged += (_, _) =>
        {
            if (_suppressEvents) return;
            var p = GetSelectedComboProfile(_cboSchedProfile);
            if (p != null) p.Schedule.Enabled = _chkSchedEnabled.Checked;
        };
        top.Controls.Add(_cboSchedProfile);
        top.Controls.Add(_chkSchedEnabled);

        var weekCard = CreateCardPanel();
        weekCard.Dock = DockStyle.Fill;
        weekCard.Padding = new Padding(10);
        var weekGrid = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        weekGrid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        weekGrid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var weekEdit = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 0, 0, 6) };
        weekEdit.Controls.Add(new Label { Text = "Lịch tuần — Thứ:", AutoSize = true, Margin = new Padding(0, 6, 4, 0), Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) });
        _cboWeekDay = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 115 };
        foreach (DayOfWeek d in Enum.GetValues<DayOfWeek>()) _cboWeekDay.Items.Add(d);
        _cboWeekDay.SelectedIndex = 0;
        weekEdit.Controls.Add(_cboWeekDay);
        weekEdit.Controls.Add(new Label { Text = "Phút (0=∞):", AutoSize = true, Margin = new Padding(8, 6, 4, 0) });
        _numDayMaxMin = new NumericUpDown { Minimum = 0, Maximum = 1440, Value = 120, Width = 65 };
        weekEdit.Controls.Add(_numDayMaxMin);
        weekEdit.Controls.Add(new Label { Text = "Khung giờ:", AutoSize = true, Margin = new Padding(8, 6, 4, 0) });
        _txtDayWindows = new TextBox { Width = 155, Text = "07:00-21:30" };
        weekEdit.Controls.Add(_txtDayWindows);
        var btnUpdateDay = CreateButton("Cập nhật ngày", ModernTheme.Primary, Color.White);
        btnUpdateDay.Click += (_, _) => UpdateWeeklyDayRule();
        weekEdit.Controls.Add(btnUpdateDay);

        _lvWeeklySchedule = new DoubleBufferedListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, BackColor = ModernTheme.CardBg };
        _lvWeeklySchedule.Columns.Add("Thứ", 150);
        _lvWeeklySchedule.Columns.Add("Giới hạn phút/ngày", 160);
        _lvWeeklySchedule.Columns.Add("Khung giờ được phép", 450);

        weekGrid.Controls.Add(weekEdit, 0, 0);
        weekGrid.Controls.Add(_lvWeeklySchedule, 0, 1);
        weekCard.Controls.Add(weekGrid);

        var specCard = CreateCardPanel();
        specCard.Dock = DockStyle.Fill;
        specCard.Margin = new Padding(0, 8, 0, 0);
        specCard.Padding = new Padding(10);
        var specGrid = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        specGrid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        specGrid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var specEdit = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 0, 0, 6) };
        specEdit.Controls.Add(new Label { Text = "Lịch đặc biệt:", AutoSize = true, Margin = new Padding(0, 6, 4, 0), Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) });
        _txtSpecName = new TextBox { Width = 115, PlaceholderText = "Nghỉ Tết / Thi" };
        specEdit.Controls.Add(_txtSpecName);
        _dtSpecStart = new DateTimePicker { Format = DateTimePickerFormat.Short, Width = 95 };
        _dtSpecEnd = new DateTimePicker { Format = DateTimePickerFormat.Short, Width = 95 };
        specEdit.Controls.Add(_dtSpecStart);
        specEdit.Controls.Add(_dtSpecEnd);
        _numSpecPriority = new NumericUpDown { Minimum = 1, Maximum = 100, Value = 10, Width = 48 };
        _numSpecMaxMin = new NumericUpDown { Minimum = 0, Maximum = 1440, Value = 180, Width = 62 };
        _txtSpecWindows = new TextBox { Width = 120, Text = "08:00-22:00" };
        specEdit.Controls.Add(new Label { Text = "Ưu tiên:", AutoSize = true, Margin = new Padding(4, 6, 2, 0) });
        specEdit.Controls.Add(_numSpecPriority);
        specEdit.Controls.Add(new Label { Text = "Phút:", AutoSize = true, Margin = new Padding(4, 6, 2, 0) });
        specEdit.Controls.Add(_numSpecMaxMin);
        specEdit.Controls.Add(_txtSpecWindows);
        var btnAddSpec = CreateButton("+ Thêm kỳ", ModernTheme.Primary, Color.White);
        btnAddSpec.Click += (_, _) => AddSpecialScheduleRule();
        specEdit.Controls.Add(btnAddSpec);

        _lvSpecialSchedules = new DoubleBufferedListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, BackColor = ModernTheme.CardBg };
        _lvSpecialSchedules.Columns.Add("Tên kỳ đặc biệt", 200);
        _lvSpecialSchedules.Columns.Add("Từ ngày", 110);
        _lvSpecialSchedules.Columns.Add("Đến ngày", 110);
        _lvSpecialSchedules.Columns.Add("Ưu tiên", 80);
        _lvSpecialSchedules.Columns.Add("Phút/ngày", 100);
        _lvSpecialSchedules.Columns.Add("Khung giờ", 220);

        specGrid.Controls.Add(specEdit, 0, 0);
        specGrid.Controls.Add(_lvSpecialSchedules, 0, 1);
        specCard.Controls.Add(specGrid);

        var bot = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, Margin = new Padding(0, 8, 0, 0) };
        var btnDelSpec = CreateOutlineButton("Xóa lịch đặc biệt đã chọn");
        btnDelSpec.Click += (_, _) => DeleteSelectedSpecialSchedule();
        var btnSaveSched = CreateButton("Lưu & Áp dụng ngay", ModernTheme.Success, Color.White);
        btnSaveSched.Click += (_, _) => SaveAndReloadWithToast("Đã lưu lịch thời gian & kỳ nghỉ.");
        bot.Controls.Add(btnDelSpec);
        bot.Controls.Add(btnSaveSched);

        layout.Controls.Add(top, 0, 0);
        layout.Controls.Add(weekCard, 0, 1);
        layout.Controls.Add(specCard, 0, 2);
        layout.Controls.Add(bot, 0, 3);
        page.Controls.Add(layout);
        return page;
    }

    private Panel BuildReportsAndLogsPage()
    {
        var page = new DoubleBufferedPanel();
        var layout = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 48));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 52));

        var repBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 0, 0, 6) };
        repBar.Controls.Add(new Label { Text = "Từ ngày:", AutoSize = true, Margin = new Padding(0, 6, 4, 0) });
        _dtReportFrom = new DateTimePicker { Format = DateTimePickerFormat.Short, Width = 110, Value = DateTime.Today.AddDays(-6) };
        repBar.Controls.Add(_dtReportFrom);
        repBar.Controls.Add(new Label { Text = "Đến ngày:", AutoSize = true, Margin = new Padding(8, 6, 4, 0) });
        _dtReportTo = new DateTimePicker { Format = DateTimePickerFormat.Short, Width = 110, Value = DateTime.Today };
        repBar.Controls.Add(_dtReportTo);
        var btnLoadReport = CreateOutlineButton("Xem thống kê");
        btnLoadReport.Click += (_, _) => RefreshReportTable();
        var btnExportCsv = CreateButton("Xuất báo cáo CSV", ModernTheme.Success, Color.White);
        btnExportCsv.Click += (_, _) => ExportCsvFromUi();
        repBar.Controls.Add(btnLoadReport);
        repBar.Controls.Add(btnExportCsv);

        _lvReportSummary = new DoubleBufferedListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, BackColor = ModernTheme.CardBg };
        _lvReportSummary.Columns.Add("Ngày", 100);
        _lvReportSummary.Columns.Add("Tài khoản", 130);
        _lvReportSummary.Columns.Add("Tổng dùng", 90);
        _lvReportSummary.Columns.Add("Học tập", 80);
        _lvReportSummary.Columns.Add("Trò chơi", 80);
        _lvReportSummary.Columns.Add("Chặn Web", 85);
        _lvReportSummary.Columns.Add("Chặn App", 85);
        _lvReportSummary.Columns.Add("Chặn Cài đặt", 95);
        _lvReportSummary.Columns.Add("Top Apps", 240);

        var logBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 8, 0, 6) };
        _rbLogBlocked = new RadioButton { Text = "blocked.log", Checked = true, AutoSize = true, Margin = new Padding(0, 5, 10, 0) };
        _rbLogService = new RadioButton { Text = "service.log", AutoSize = true, Margin = new Padding(0, 5, 12, 0) };
        _rbLogBlocked.CheckedChanged += (_, _) => RefreshLogs();
        _rbLogService.CheckedChanged += (_, _) => RefreshLogs();
        _chkAutoRefreshLogs = new CheckBox { Text = "Tự làm mới (3s)", Checked = true, AutoSize = true, Margin = new Padding(0, 5, 12, 0) };
        var btnRefLog = CreateOutlineButton("Làm mới log");
        btnRefLog.Click += (_, _) => RefreshLogs();
        var btnClrLog = CreateOutlineButton("Xóa log");
        btnClrLog.Click += (_, _) => ClearCurrentLog();
        var btnOpenLogDir = CreateOutlineButton("Mở thư mục log");
        btnOpenLogDir.Click += (_, _) => OpenLogDirectory();
        logBar.Controls.AddRange(new Control[] { _rbLogBlocked, _rbLogService, _chkAutoRefreshLogs, btnRefLog, btnClrLog, btnOpenLogDir });

        _txtLogs = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = new Font("Consolas", 9.5F),
            BackColor = Color.FromArgb(17, 24, 39),
            ForeColor = Color.FromArgb(229, 231, 235)
        };

        layout.Controls.Add(repBar, 0, 0);
        layout.Controls.Add(_lvReportSummary, 0, 1);
        layout.Controls.Add(logBar, 0, 2);
        layout.Controls.Add(_txtLogs, 0, 3);
        page.Controls.Add(layout);
        return page;
    }

    private Panel BuildSystemAndProtectionPage()
    {
        var page = new DoubleBufferedPanel();
        var layout = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var protCard = CreateCardPanel();
        protCard.Dock = DockStyle.Top;
        protCard.AutoSize = true;
        protCard.Padding = new Padding(10);

        var protGrid = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, AutoSize = true };
        protGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 48));
        protGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 52));

        var pwFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        pwFlow.Controls.Add(new Label { Text = "Mật khẩu ứng dụng:", AutoSize = true, Margin = new Padding(0, 6, 4, 0), Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) });
        _txtNewPassword = new TextBox { Width = 135, UseSystemPasswordChar = true, PlaceholderText = "Nhập mật khẩu mới" };
        var btnSetPw = CreateButton("Đặt mật khẩu", ModernTheme.Primary, Color.White);
        btnSetPw.Click += (_, _) => SetAppPasswordFromUi();
        var btnClrPw = CreateOutlineButton("Gỡ mật khẩu");
        btnClrPw.Click += (_, _) => ClearAppPasswordFromUi();
        _lblPasswordStatus = new Label { AutoSize = true, ForeColor = ModernTheme.TextMuted, Margin = new Padding(0, 6, 0, 0) };
        pwFlow.Controls.AddRange(new Control[] { _txtNewPassword, btnSetPw, btnClrPw, _lblPasswordStatus });

        var drvFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        drvFlow.Controls.Add(new Label { Text = "Khóa ổ dữ liệu (trừ C:\\):", AutoSize = true, Margin = new Padding(0, 6, 4, 0), Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) });
        _cboDriveProfile = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 145 };
        _cboDriveProfile.SelectedIndexChanged += (_, _) => RefreshDriveChecklist();
        _clbDataDrives = new CheckedListBox { Height = 46, Width = 175, CheckOnClick = true };
        var btnSaveDrives = CreateButton("Lưu khóa ổ", ModernTheme.Warning, Color.White);
        btnSaveDrives.Click += (_, _) => SaveDriveLocksForProfile();
        drvFlow.Controls.AddRange(new Control[] { _cboDriveProfile, _clbDataDrives, btnSaveDrives });

        protGrid.Controls.Add(pwFlow, 0, 0);
        protGrid.Controls.Add(drvFlow, 1, 0);
        protCard.Controls.Add(protGrid);

        var netCard = CreateCardPanel();
        netCard.Dock = DockStyle.Top;
        netCard.AutoSize = true;
        netCard.Margin = new Padding(0, 8, 0, 0);
        netCard.Padding = new Padding(10);

        var netRow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        _lblInstallInfo = new Label { AutoSize = true, ForeColor = ModernTheme.TextMuted, Margin = new Padding(0, 5, 12, 0) };
        netRow.Controls.Add(_lblInstallInfo);
        netRow.Controls.Add(new Label { Text = "Proxy Port:", AutoSize = true, Margin = new Padding(0, 6, 4, 0) });
        _numProxyPort = new NumericUpDown { Minimum = 1024, Maximum = 65535, Value = 18443, Width = 72 };
        netRow.Controls.Add(_numProxyPort);
        netRow.Controls.Add(new Label { Text = "TCP:", AutoSize = true, Margin = new Padding(6, 6, 4, 0) });
        _txtTcpPorts = new TextBox { Width = 145 };
        netRow.Controls.Add(_txtTcpPorts);
        netRow.Controls.Add(new Label { Text = "UDP:", AutoSize = true, Margin = new Padding(6, 6, 4, 0) });
        _txtUdpPorts = new TextBox { Width = 85 };
        netRow.Controls.Add(_txtUdpPorts);
        _chkBlockVpnPorts = new PillToggleSwitch { Text = "Chặn cổng VPN (WFP)", Checked = true, Width = 200, Margin = new Padding(6, 2, 8, 0) };
        netRow.Controls.Add(_chkBlockVpnPorts);
        var btnSavePorts = CreateButton("Lưu mạng", ModernTheme.Primary, Color.White);
        btnSavePorts.Click += (_, _) => SaveNetworkSettings();
        netRow.Controls.Add(btnSavePorts);
        netCard.Controls.Add(netRow);

        var actionStack = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 8, 0, 6) };
        var btnInstall = CreateButton("Cài/Cập nhật Service", ModernTheme.Primary, Color.White);
        btnInstall.Click += (_, _) => InstallServiceFromUi();
        var btnRestart = CreateOutlineButton("Khởi động lại");
        btnRestart.Click += (_, _) => RunServiceAction("khởi động lại", ServiceInstaller.Restart);
        var btnUninstall = CreateButton("Gỡ Service", ModernTheme.Danger, Color.White);
        btnUninstall.Click += (_, _) => UninstallServiceFromUi();
        _btnRunSelfTest = CreateButton("Self-Test", ModernTheme.Success, Color.White);
        _btnRunSelfTest.Click += async (_, _) => await RunCliToConsoleAsync("selftest");
        _cboTestUser = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 125, Margin = new Padding(12, 2, 4, 0) };
        _txtTestDomain = new TextBox { Text = "facebook.com", Width = 130, Margin = new Padding(0, 2, 4, 0) };
        _btnRunUserTest = CreateButton("Test User (test-user)", ModernTheme.Primary, Color.White);
        _btnRunUserTest.Click += async (_, _) =>
        {
            string user = _cboTestUser.SelectedItem?.ToString() ?? Environment.UserName;
            string dom = string.IsNullOrWhiteSpace(_txtTestDomain.Text) ? "facebook.com" : _txtTestDomain.Text.Trim();
            await RunCliToConsoleAsync($"test-user \"{user}\" \"{dom}\"");
        };
        actionStack.Controls.AddRange(new Control[] { btnInstall, btnRestart, btnUninstall, _btnRunSelfTest, _cboTestUser, _txtTestDomain, _btnRunUserTest });

        _txtSelfTestOutput = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = new Font("Consolas", 9.5F),
            BackColor = Color.FromArgb(17, 24, 39),
            ForeColor = Color.FromArgb(167, 243, 208),
            Text = "Nhấn 'Self-Test' hoặc 'Test User (test-user)' để kiểm tra thực tế."
        };

        layout.Controls.Add(protCard, 0, 0);
        layout.Controls.Add(netCard, 0, 1);
        layout.Controls.Add(actionStack, 0, 2);
        layout.Controls.Add(_txtSelfTestOutput, 0, 3);
        page.Controls.Add(layout);
        return page;
    }

    private Panel BuildHelpAndDonatePage()
    {
        const string zaloPhone = "0976560732";
        const string zaloUrl = "https://zalo.me/0976560732";
        const string bankName = "MB Bank (Ngân hàng Quân Đội)";
        const string accountHolder = "LE XUAN TIEN";
        const string accountNumber = "366936666888";

        var page = new DoubleBufferedPanel();
        var cols = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
        cols.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 54));
        cols.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 46));

        var leftStack = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, Padding = new Padding(0, 0, 6, 0) };
        leftStack.RowStyles.Add(new RowStyle(SizeType.Percent, 58));
        leftStack.RowStyles.Add(new RowStyle(SizeType.Percent, 42));

        var guideCard = CreateCardPanel();
        guideCard.Dock = DockStyle.Fill;
        guideCard.Padding = new Padding(16);
        var guideFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        guideFlow.Controls.Add(new Label { Text = "Hướng dẫn sử dụng nhanh Safechild", Font = new Font("Segoe UI", 11.5F, FontStyle.Bold), AutoSize = true, Margin = new Padding(0, 0, 0, 8) });
        foreach (string step in new[]
        {
            "1. Bấm 'Cài đặt Service' để chạy ngầm LOCAL SYSTEM và bật Tray Agent trong User Session.",
            "2. Vào 'Người dùng & Hồ sơ' → chọn User (hoặc bấm '+ Tạo Standard User') → áp dụng mẫu độ tuổi.",
            "3. Cấu hình Website + Anti-VPN/DoH, Ứng dụng .exe (giới hạn phút), Lịch tuần & Kỳ nghỉ.",
            "4. Xem Dashboard Tổng quan, Xuất CSV hoặc dùng 'Mở khóa bộ cài 15 phút' khi cần cài phần mềm."
        })
        {
            guideFlow.Controls.Add(new Label { Text = step, AutoSize = true, MaximumSize = new Size(440, 0), Margin = new Padding(0, 0, 0, 6) });
        }
        guideFlow.Controls.Add(new Label { Text = "Phiên bản: Safechild / WebGuard v1.0.0 (WFP ALE_USER_ID + Local SNI Proxy + App & Schedule Engine)", ForeColor = ModernTheme.TextMuted, Font = new Font("Segoe UI", 8.5F), AutoSize = true, MaximumSize = new Size(440, 0), Margin = new Padding(0, 10, 0, 0) });
        guideCard.Controls.Add(guideFlow);

        var contactCard = CreateCardPanel();
        contactCard.Dock = DockStyle.Fill;
        contactCard.Margin = new Padding(0, 10, 0, 0);
        contactCard.Padding = new Padding(16);
        var contactFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        contactFlow.Controls.Add(new Label { Text = "Liên hệ hỗ trợ kỹ thuật", Font = new Font("Segoe UI", 11.5F, FontStyle.Bold), AutoSize = true, Margin = new Padding(0, 0, 0, 8) });
        contactFlow.Controls.Add(new Label { Text = $"Tác giả: {accountHolder}", AutoSize = true, Margin = new Padding(0, 0, 0, 4) });
        contactFlow.Controls.Add(new Label { Text = $"Zalo hỗ trợ: {zaloPhone}", Font = new Font("Segoe UI", 10.5F, FontStyle.Bold), ForeColor = ModernTheme.Primary, AutoSize = true, Margin = new Padding(0, 0, 0, 4) });
        contactFlow.Controls.Add(new Label { Text = $"Link Zalo: {zaloUrl}", ForeColor = ModernTheme.TextMuted, AutoSize = true, Margin = new Padding(0, 0, 0, 10) });

        var zaloBtnRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        var btnOpenZalo = CreateButton("Mở Zalo hỗ trợ", ModernTheme.Primary, Color.White);
        btnOpenZalo.Click += (_, _) => OpenExternalUrl(zaloUrl);
        var btnCopyZalo = CreateOutlineButton($"Copy SĐT ({zaloPhone})");
        btnCopyZalo.Margin = new Padding(8, 0, 0, 0);
        btnCopyZalo.Click += (_, _) => CopyWithFeedback(zaloPhone, "Đã sao chép SĐT Zalo!");
        zaloBtnRow.Controls.Add(btnOpenZalo);
        zaloBtnRow.Controls.Add(btnCopyZalo);
        contactFlow.Controls.Add(zaloBtnRow);
        contactCard.Controls.Add(contactFlow);

        leftStack.Controls.Add(guideCard, 0, 0);
        leftStack.Controls.Add(contactCard, 0, 1);

        var donateCard = CreateCardPanel();
        donateCard.Dock = DockStyle.Fill;
        donateCard.Margin = new Padding(6, 0, 0, 0);
        donateCard.Padding = new Padding(16);

        var donateLayout = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        donateLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        donateLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        donateLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        donateLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var donateHeader = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
        donateHeader.Controls.Add(new Label { Text = "Ủng hộ phát triển phần mềm (Donate)", Font = new Font("Segoe UI", 11.5F, FontStyle.Bold), AutoSize = true });
        donateHeader.Controls.Add(new Label { Text = "Quét mã VietQR bằng App Ngân hàng hoặc Ví điện tử:", ForeColor = ModernTheme.TextMuted, AutoSize = true, Margin = new Padding(0, 2, 0, 8) });

        _donateQrPicture = new PictureBox
        {
            Dock = DockStyle.Fill,
            SizeMode = PictureBoxSizeMode.Zoom,
            BackColor = Color.FromArgb(249, 250, 251),
            Image = LoadEmbeddedDonateQr()
        };

        var bankInfo = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Margin = new Padding(0, 10, 0, 6) };
        bankInfo.Controls.Add(new Label { Text = $"Ngân hàng : {bankName}", AutoSize = true, Margin = new Padding(0, 0, 0, 2) });
        bankInfo.Controls.Add(new Label { Text = $"Chủ TK    : {accountHolder}", Font = new Font("Segoe UI", 9.5F, FontStyle.Bold), AutoSize = true, Margin = new Padding(0, 0, 0, 2) });
        bankInfo.Controls.Add(new Label { Text = $"Số TK     : {accountNumber}", Font = new Font("Segoe UI", 10.5F, FontStyle.Bold), ForeColor = ModernTheme.Success, AutoSize = true });

        var donateBtnRow = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false };
        var btnCopyStk = CreateButton($"Copy STK ({accountNumber})", ModernTheme.Success, Color.White);
        btnCopyStk.Click += (_, _) => CopyWithFeedback(accountNumber, "Đã sao chép STK!");
        _lblCopyFeedback = new Label { Text = string.Empty, ForeColor = ModernTheme.Success, Font = new Font("Segoe UI", 9F, FontStyle.Bold), AutoSize = true, Margin = new Padding(10, 6, 0, 0) };
        donateBtnRow.Controls.Add(btnCopyStk);
        donateBtnRow.Controls.Add(_lblCopyFeedback);

        donateLayout.Controls.Add(donateHeader, 0, 0);
        donateLayout.Controls.Add(_donateQrPicture, 0, 1);
        donateLayout.Controls.Add(bankInfo, 0, 2);
        donateLayout.Controls.Add(donateBtnRow, 0, 3);
        donateCard.Controls.Add(donateLayout);

        cols.Controls.Add(leftStack, 0, 0);
        cols.Controls.Add(donateCard, 1, 0);
        page.Controls.Add(cols);
        return page;
    }

    private void SyncProfileSelectors()
    {
        _suppressEvents = true;
        PopulateCombo(_cboOverviewProfile, includeGlobal: true, globalLabel: "Tất cả hồ sơ");
        PopulateCombo(_cboWebScope, includeGlobal: true, globalLabel: "Quy tắc chung (Toàn hệ thống)");
        PopulateCombo(_cboAppProfile, includeGlobal: false, globalLabel: string.Empty);
        PopulateCombo(_cboSchedProfile, includeGlobal: false, globalLabel: string.Empty);
        PopulateCombo(_cboDriveProfile, includeGlobal: false, globalLabel: string.Empty);
        _suppressEvents = false;

        LoadWebScopePresetsAndDomains();
        RefreshAppsTab();
        RefreshScheduleTab();
        RefreshDriveChecklist();
    }

    private void PopulateCombo(ComboBox combo, bool includeGlobal, string globalLabel)
    {
        string? prevSid = (combo.SelectedItem as ProfileComboItem)?.Profile?.TargetSid;
        combo.Items.Clear();
        if (includeGlobal) combo.Items.Add(new ProfileComboItem(globalLabel, null));
        foreach (var p in _config.Profiles) combo.Items.Add(new ProfileComboItem($"{p.DisplayName} ({p.Username})", p));

        int idx = 0;
        if (!string.IsNullOrEmpty(prevSid))
        {
            for (int i = 0; i < combo.Items.Count; i++)
            {
                if (((ProfileComboItem)combo.Items[i]!).Profile?.TargetSid.Equals(prevSid, StringComparison.OrdinalIgnoreCase) == true)
                {
                    idx = i;
                    break;
                }
            }
        }
        if (combo.Items.Count > 0) combo.SelectedIndex = idx;
    }

    private static ChildProfile? GetSelectedComboProfile(ComboBox combo) => (combo.SelectedItem as ProfileComboItem)?.Profile;

    private void LoadWebScopePresetsAndDomains()
    {
        var profile = GetSelectedComboProfile(_cboWebScope);
        var activePresets = profile != null ? profile.CategoryPresets : _config.GlobalCategoryPresets;
        _txtAllowedDomainInput.Enabled = profile != null;

        _suppressEvents = true;
        foreach (var kv in _presetChecks) kv.Value.Checked = activePresets.Contains(kv.Key, StringComparer.OrdinalIgnoreCase);
        _suppressEvents = false;
        RefreshDomainsList();
    }

    private void OnPresetCheckboxChanged(string presetName, bool isChecked)
    {
        if (_suppressEvents) return;
        var profile = GetSelectedComboProfile(_cboWebScope);
        var list = profile != null ? profile.CategoryPresets : _config.GlobalCategoryPresets;
        if (isChecked) { if (!list.Contains(presetName, StringComparer.OrdinalIgnoreCase)) list.Add(presetName); }
        else list.RemoveAll(p => p.Equals(presetName, StringComparison.OrdinalIgnoreCase));
    }

    private void AddDomainsFromInputs()
    {
        string[] blockedParts = _txtDomainInput.Text.Split(new[] { ',', ';', ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        AddBlockedDomainsToScope(blockedParts);
        _txtDomainInput.Clear();

        var profile = GetSelectedComboProfile(_cboWebScope);
        if (profile != null && !string.IsNullOrWhiteSpace(_txtAllowedDomainInput.Text))
        {
            foreach (string raw in _txtAllowedDomainInput.Text.Split(new[] { ',', ';', ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string norm = DomainMatcher.NormalizePattern(raw);
                if (!string.IsNullOrEmpty(norm) && !profile.AllowedDomains.Contains(norm, StringComparer.OrdinalIgnoreCase)) profile.AllowedDomains.Add(norm);
            }
            _txtAllowedDomainInput.Clear();
            RefreshDomainsList();
        }
    }

    private void AddBlockedDomainsToScope(IEnumerable<string> rawDomains)
    {
        var profile = GetSelectedComboProfile(_cboWebScope);
        var list = profile != null ? profile.BlockedDomains : _config.BlockedDomains;
        foreach (string raw in rawDomains)
        {
            string norm = DomainMatcher.NormalizePattern(raw);
            if (!string.IsNullOrEmpty(norm) && !list.Contains(norm, StringComparer.OrdinalIgnoreCase)) list.Add(norm);
        }
        _config.Normalize();
        RefreshDomainsList();
    }

    private void RemoveSelectedDomainsFromScope()
    {
        if (_lvDomains.SelectedItems.Count == 0) return;
        var profile = GetSelectedComboProfile(_cboWebScope);
        var blockedList = profile != null ? profile.BlockedDomains : _config.BlockedDomains;
        foreach (ListViewItem item in _lvDomains.SelectedItems)
        {
            string domain = item.Text;
            if (item.SubItems[1].Text == "Ngoại lệ" && profile != null) profile.AllowedDomains.RemoveAll(d => d.Equals(domain, StringComparison.OrdinalIgnoreCase));
            else blockedList.RemoveAll(d => d.Equals(domain, StringComparison.OrdinalIgnoreCase));
        }
        RefreshDomainsList();
    }

    private void RefreshDomainsList()
    {
        var profile = GetSelectedComboProfile(_cboWebScope);
        var blockedList = profile != null ? profile.BlockedDomains : _config.BlockedDomains;
        var allowedList = profile != null ? profile.AllowedDomains : new List<string>();
        string filter = _txtDomainSearch.Text.Trim();

        _lvDomains.BeginUpdate();
        _lvDomains.Items.Clear();
        foreach (string d in blockedList.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            if (!string.IsNullOrEmpty(filter) && !d.Contains(filter, StringComparison.OrdinalIgnoreCase)) continue;
            var item = new ListViewItem(d);
            item.SubItems.Add("Chặn");
            item.SubItems.Add($"Chặn {d} và *.{d}");
            _lvDomains.Items.Add(item);
        }
        foreach (string d in allowedList.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            if (!string.IsNullOrEmpty(filter) && !d.Contains(filter, StringComparison.OrdinalIgnoreCase)) continue;
            var item = new ListViewItem(d) { ForeColor = ModernTheme.Success };
            item.SubItems.Add("Ngoại lệ");
            item.SubItems.Add($"Cho phép riêng {d} cho {profile!.DisplayName}");
            _lvDomains.Items.Add(item);
        }
        _lvDomains.EndUpdate();
        _lblDomainCount.Text = $"{blockedList.Count} chặn / {allowedList.Count} ngoại lệ";
    }

    private void PopulateRunningProcessesCombo()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            try { if (p.Id > 4 && InstallerBlocker.TryGetProcessImagePath((uint)p.Id) is string path) names.Add(Path.GetFileName(path)); }
            catch { }
            finally { p.Dispose(); }
        }
        _cboRunningProcesses.Items.Clear();
        foreach (string n in names.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)) _cboRunningProcesses.Items.Add(n);
        if (_cboRunningProcesses.Items.Count > 0) _cboRunningProcesses.SelectedIndex = 0;
    }

    private void RefreshAppsTab()
    {
        var profile = GetSelectedComboProfile(_cboAppProfile);
        _lvApps.BeginUpdate();
        _lvApps.Items.Clear();
        if (profile != null)
        {
            foreach (var r in profile.AppRules)
            {
                var item = new ListViewItem(r.Name) { Tag = r };
                item.SubItems.Add(r.Group);
                item.SubItems.Add(string.Join(", ", r.MatchExeNames));
                item.SubItems.Add(r.DailyLimitMinutes > 0 ? $"{r.DailyLimitMinutes} phút" : "Không giới hạn");
                item.SubItems.Add(r.Locked ? "KHÓA HẲN" : "Theo giờ");
                item.SubItems.Add(r.ActionOnExpire);
                _lvApps.Items.Add(item);
            }
        }
        _lvApps.EndUpdate();
    }

    private void AddAppRuleToSelectedProfile()
    {
        var profile = GetSelectedComboProfile(_cboAppProfile);
        if (profile == null) { ShowToast("Hãy bật quản lý hoặc tạo Hồ sơ trong mục 'Người dùng & Hồ sơ' trước.", ModernTheme.Warning); return; }
        string exe = _txtAppExe.Text.Trim();
        if (string.IsNullOrWhiteSpace(exe)) { ShowToast("Vui lòng nhập tên file .exe.", ModernTheme.Warning); return; }
        if (!exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) exe += ".exe";

        string name = string.IsNullOrWhiteSpace(_txtAppName.Text) ? Path.GetFileNameWithoutExtension(exe) : _txtAppName.Text.Trim();
        profile.AppRules.Add(new AppRule
        {
            Name = name,
            Group = _cboAppGroup.SelectedItem?.ToString() ?? AppGroup.Other,
            MatchExeNames = new List<string> { exe },
            MatchOriginalFilenames = new List<string> { exe },
            DailyLimitMinutes = (int)_numAppMinutes.Value,
            ActionOnExpire = _cboAppAction.SelectedItem?.ToString() ?? AppExpireAction.CountdownKill,
            Locked = _chkAppLocked.Checked
        });
        _txtAppName.Clear();
        _txtAppExe.Clear();
        RefreshAppsTab();
        ShowToast($"Đã thêm quy tắc '{name}' (bấm Lưu & Áp dụng ngay để kích hoạt).", ModernTheme.Primary);
    }

    private void DeleteSelectedAppRule()
    {
        var profile = GetSelectedComboProfile(_cboAppProfile);
        if (profile == null || _lvApps.SelectedItems.Count == 0) return;
        foreach (ListViewItem item in _lvApps.SelectedItems) if (item.Tag is AppRule r) profile.AppRules.Remove(r);
        RefreshAppsTab();
    }

    private void RefreshScheduleTab()
    {
        var profile = GetSelectedComboProfile(_cboSchedProfile);
        _suppressEvents = true;
        _chkSchedEnabled.Checked = profile?.Schedule.Enabled ?? false;
        _suppressEvents = false;

        _lvWeeklySchedule.BeginUpdate();
        _lvWeeklySchedule.Items.Clear();
        if (profile != null)
        {
            foreach (var d in profile.Schedule.Weekly)
            {
                var item = new ListViewItem(d.Day.ToString());
                item.SubItems.Add(d.DailyMaxMinutes > 0 ? $"{d.DailyMaxMinutes} phút" : "Không giới hạn");
                item.SubItems.Add(d.AllowedWindows.Count > 0 ? string.Join(", ", d.AllowedWindows) : "Cả ngày");
                _lvWeeklySchedule.Items.Add(item);
            }
        }
        _lvWeeklySchedule.EndUpdate();

        _lvSpecialSchedules.BeginUpdate();
        _lvSpecialSchedules.Items.Clear();
        if (profile != null)
        {
            foreach (var s in profile.Schedule.Special)
            {
                var item = new ListViewItem(s.Name) { Tag = s };
                item.SubItems.Add(s.StartDate);
                item.SubItems.Add(s.EndDate);
                item.SubItems.Add(s.Priority.ToString());
                item.SubItems.Add(s.DailyMaxMinutes > 0 ? $"{s.DailyMaxMinutes} phút" : "Không giới hạn");
                item.SubItems.Add(s.AllowedWindows.Count > 0 ? string.Join(", ", s.AllowedWindows) : "Cả ngày");
                _lvSpecialSchedules.Items.Add(item);
            }
        }
        _lvSpecialSchedules.EndUpdate();
    }

    private void UpdateWeeklyDayRule()
    {
        var profile = GetSelectedComboProfile(_cboSchedProfile);
        if (profile == null || _cboWeekDay.SelectedItem is not DayOfWeek day) return;
        var rule = profile.Schedule.Weekly.FirstOrDefault(w => w.Day == day);
        if (rule != null)
        {
            rule.DailyMaxMinutes = (int)_numDayMaxMin.Value;
            rule.AllowedWindows = _txtDayWindows.Text.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .Where(w => ScheduleEvaluator.TryParseWindow(w, out _, out _)).ToList();
        }
        RefreshScheduleTab();
    }

    private void AddSpecialScheduleRule()
    {
        var profile = GetSelectedComboProfile(_cboSchedProfile);
        if (profile == null) return;
        string name = string.IsNullOrWhiteSpace(_txtSpecName.Text) ? "Kỳ nghỉ đặc biệt" : _txtSpecName.Text.Trim();
        profile.Schedule.Special.Add(new SpecialScheduleRule
        {
            Name = name,
            StartDate = _dtSpecStart.Value.ToString("yyyy-MM-dd"),
            EndDate = _dtSpecEnd.Value.ToString("yyyy-MM-dd"),
            Priority = (int)_numSpecPriority.Value,
            DailyMaxMinutes = (int)_numSpecMaxMin.Value,
            AllowedWindows = _txtSpecWindows.Text.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .Where(w => ScheduleEvaluator.TryParseWindow(w, out _, out _)).ToList(),
            Enabled = true
        });
        _txtSpecName.Clear();
        RefreshScheduleTab();
    }

    private void DeleteSelectedSpecialSchedule()
    {
        var profile = GetSelectedComboProfile(_cboSchedProfile);
        if (profile == null || _lvSpecialSchedules.SelectedItems.Count == 0) return;
        foreach (ListViewItem item in _lvSpecialSchedules.SelectedItems) if (item.Tag is SpecialScheduleRule r) profile.Schedule.Special.Remove(r);
        RefreshScheduleTab();
    }

    private void RefreshReportTable()
    {
        var reports = UsageTracker.LoadRange(_dtReportFrom.Value.Date, _dtReportTo.Value.Date);
        _lvReportSummary.BeginUpdate();
        _lvReportSummary.Items.Clear();
        foreach (var day in reports.OrderByDescending(r => r.Date, StringComparer.Ordinal))
        {
            foreach (var p in day.Profiles.Values.OrderBy(x => x.Username, StringComparer.OrdinalIgnoreCase))
            {
                p.CategorySeconds.TryGetValue(AppGroup.Study, out int st);
                p.CategorySeconds.TryGetValue(AppGroup.Game, out int gm);
                string top = string.Join(", ", p.AppSeconds.OrderByDescending(kv => kv.Value).Take(3).Select(kv => $"{kv.Key}:{kv.Value / 60}m"));
                var item = new ListViewItem(day.Date);
                item.SubItems.Add(p.Username);
                item.SubItems.Add($"{p.TotalPcSeconds / 60}p");
                item.SubItems.Add($"{st / 60}p");
                item.SubItems.Add($"{gm / 60}p");
                item.SubItems.Add(p.WebBlockedCount.ToString());
                item.SubItems.Add(p.AppBlockedCount.ToString());
                item.SubItems.Add(p.InstallerBlockedCount.ToString());
                item.SubItems.Add(top);
                _lvReportSummary.Items.Add(item);
            }
        }
        _lvReportSummary.EndUpdate();
    }

    private void ExportCsvFromUi()
    {
        using var sfd = new SaveFileDialog { Filter = "CSV files (*.csv)|*.csv", FileName = $"Safechild_Report_{DateTime.Today:yyyyMMdd}.csv" };
        if (sfd.ShowDialog() != DialogResult.OK) return;
        try
        {
            int rows = CsvReportExporter.ExportRange(sfd.FileName, _dtReportFrom.Value.Date, _dtReportTo.Value.Date);
            ShowToast($"Đã xuất {rows} dòng báo cáo ra {Path.GetFileName(sfd.FileName)}", ModernTheme.Success);
        }
        catch (Exception ex) { ShowToast($"Lỗi xuất CSV: {ex.Message}", ModernTheme.Danger); }
    }

    private void RefreshProtectionAndDrives()
    {
        _lblPasswordStatus.Text = PasswordProtection.IsPasswordSet(_config.AdminPasswordHash) ? "Đang bật mật khẩu" : "Chưa đặt mật khẩu";
        RefreshDriveChecklist();
    }

    private void RefreshDriveChecklist()
    {
        var profile = GetSelectedComboProfile(_cboDriveProfile);
        _clbDataDrives.Items.Clear();
        foreach (var d in DriveLocker.GetFixedDrives())
        {
            if (d.IsSystemDrive) continue;
            bool locked = profile != null && profile.LockedDrives.Contains(d.RootPath, StringComparer.OrdinalIgnoreCase);
            _clbDataDrives.Items.Add($"{d.RootPath} ({d.VolumeLabel}, {d.TotalGb} GB)", locked);
        }
        if (_clbDataDrives.Items.Count == 0) _clbDataDrives.Items.Add("(Không có ổ dữ liệu phụ ngoài C:\\)", false);
    }

    private void SaveDriveLocksForProfile()
    {
        var profile = GetSelectedComboProfile(_cboDriveProfile);
        if (profile == null) { ShowToast("Hãy tạo ít nhất 1 Hồ sơ trước khi khóa ổ đĩa.", ModernTheme.Warning); return; }
        profile.LockedDrives.Clear();
        foreach (var checkedItem in _clbDataDrives.CheckedItems)
        {
            string s = checkedItem.ToString() ?? string.Empty;
            if (s.Length >= 3 && s[1] == ':' && !DriveLocker.IsSystemDrive(s[..3])) profile.LockedDrives.Add(s[..3]);
        }
        SaveAndReloadWithToast($"Đã cập nhật khóa ổ dữ liệu cho '{profile.DisplayName}'.");
    }

    private void SetAppPasswordFromUi()
    {
        if (string.IsNullOrWhiteSpace(_txtNewPassword.Text)) { ShowToast("Vui lòng nhập mật khẩu muốn đặt.", ModernTheme.Warning); return; }
        _config.AdminPasswordHash = PasswordProtection.HashPassword(_txtNewPassword.Text);
        _config.PasswordOnboardingDismissed = true;
        _txtNewPassword.Clear();
        _config.Save(hardenAcl: true);
        RefreshProtectionAndDrives();
        ShowToast("Đã đặt mật khẩu quản trị Safechild (PBKDF2-SHA256).", ModernTheme.Success);
    }

    private void ClearAppPasswordFromUi()
    {
        _config.AdminPasswordHash = string.Empty;
        _config.Save(hardenAcl: true);
        RefreshProtectionAndDrives();
        ShowToast("Đã gỡ mật khẩu quản trị ứng dụng.", ModernTheme.Primary);
    }

    private void SaveNetworkSettings()
    {
        if (!TryParsePortList(_txtTcpPorts.Text, out var tcpPorts) || !TryParsePortList(_txtUdpPorts.Text, out var udpPorts))
        {
            ShowToast("Danh sách cổng không hợp lệ.", ModernTheme.Warning);
            return;
        }
        _config.ProxyPort = (int)_numProxyPort.Value;
        _config.BlockedTcpPorts = tcpPorts;
        _config.BlockedUdpPorts = udpPorts;
        _config.BlockVpnPorts = _chkBlockVpnPorts.Checked;
        SaveAndReloadWithToast("Đã lưu cài đặt cổng Proxy/WFP/VPN.");
    }

    private static bool TryParsePortList(string text, out List<ushort> ports)
    {
        ports = new List<ushort>();
        foreach (string token in text.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (!ushort.TryParse(token.Trim(), out ushort p) || p == 0) return false;
            ports.Add(p);
        }
        ports = ports.Distinct().OrderBy(p => p).ToList();
        return true;
    }

    private void SaveAndReloadWithToast(string message)
    {
        try
        {
            _config.Save(hardenAcl: true);
            bool reloaded = ServiceInstaller.TrySendReload();
            RefreshServiceBadges();
            RefreshSystemInfo();
            RefreshOverviewDashboard();
            ShowToast(reloaded ? message : $"{message} (Service chưa chạy — sẽ áp dụng khi khởi động)", reloaded ? ModernTheme.Success : ModernTheme.Warning);
        }
        catch (Exception ex) { ShowToast($"Lỗi lưu cấu hình: {ex.Message}", ModernTheme.Danger); }
    }

    private void ToggleProtection()
    {
        try
        {
            _config.Enabled = !_config.Enabled;
            _config.Save(hardenAcl: true);
            ServiceInstaller.TrySendReload();
            RefreshServiceBadges();
            ShowToast(_config.Enabled ? "Đã BẬT bảo vệ Safechild." : "Đã TẠM TẮT bảo vệ Safechild.", _config.Enabled ? ModernTheme.Success : ModernTheme.Warning);
        }
        catch (Exception ex) { ShowToast($"Lỗi: {ex.Message}", ModernTheme.Danger); }
    }

    private void InstallServiceFromUi()
    {
        string? serviceExe = FindServiceExePath();
        if (serviceExe == null) { ShowToast($"Không tìm thấy WebGuard.exe tại {AppContext.BaseDirectory}.", ModernTheme.Danger); return; }
        try
        {
            Cursor = Cursors.WaitCursor;
            _config.Save(hardenAcl: true);
            ServiceInstaller.Install(serviceExe);
            string? currentGuiExe = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(currentGuiExe) && File.Exists(currentGuiExe) &&
                !string.Equals(Path.GetFullPath(currentGuiExe), Path.GetFullPath(WebGuardPaths.InstalledGuiExePath), StringComparison.OrdinalIgnoreCase))
            {
                File.Copy(currentGuiExe, WebGuardPaths.InstalledGuiExePath, overwrite: true);
            }
            RefreshServiceBadges();
            RefreshSystemInfo();
            ShowToast($"Đã cài đặt và khởi chạy {WebGuardPaths.ServiceName} thành công!", ModernTheme.Success);
        }
        catch (Exception ex) { ShowToast($"Cài đặt thất bại: {ex.Message}", ModernTheme.Danger); }
        finally { Cursor = Cursors.Default; }
    }

    private void UninstallServiceFromUi()
    {
        if (MessageBox.Show("Gỡ WebGuardService, khôi phục Proxy và mở khóa toàn bộ ổ đĩa?", "Xác nhận", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        bool purge = MessageBox.Show("Xóa luôn cấu hình và log tại C:\\ProgramData\\WebGuard?", "Xóa dữ liệu?", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes;
        try
        {
            Cursor = Cursors.WaitCursor;
            ServiceInstaller.Uninstall(purge);
            RefreshServiceBadges();
            RefreshSystemInfo();
            ShowToast("Đã gỡ bỏ WebGuardService sạch sẽ.", ModernTheme.Success);
        }
        catch (Exception ex) { ShowToast($"Gỡ thất bại: {ex.Message}", ModernTheme.Danger); }
        finally { Cursor = Cursors.Default; }
    }

    private void RunServiceAction(string label, Action action)
    {
        try { Cursor = Cursors.WaitCursor; action(); RefreshServiceBadges(); ShowToast($"Đã {label} Service thành công.", ModernTheme.Success); }
        catch (Exception ex) { ShowToast($"Không thể {label} service: {ex.Message}", ModernTheme.Danger); }
        finally { Cursor = Cursors.Default; }
    }

    private async Task RunCliToConsoleAsync(string arguments)
    {
        string? serviceExe = FindServiceExePath();
        if (serviceExe == null) { ShowToast("Không tìm thấy WebGuard.exe.", ModernTheme.Danger); return; }

        _btnRunSelfTest.Enabled = false;
        _btnRunUserTest.Enabled = false;
        _btnTestSelectedUser.Enabled = false;
        _txtSelfTestOutput.Text = $"Đang chạy: \"{serviceExe}\" {arguments} ...\r\n";

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = serviceExe,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            using var proc = Process.Start(psi);
            if (proc == null) return;

            string stdOut = await proc.StandardOutput.ReadToEndAsync();
            string stdErr = await proc.StandardError.ReadToEndAsync();
            await proc.WaitForExitAsync();

            var sb = new StringBuilder();
            if (!string.IsNullOrEmpty(stdOut)) sb.AppendLine(stdOut.TrimEnd());
            if (!string.IsNullOrEmpty(stdErr)) sb.AppendLine(stdErr.TrimEnd());
            sb.AppendLine($"[ExitCode = {proc.ExitCode}]");
            _txtSelfTestOutput.Text = sb.ToString();
            RefreshLogs();
        }
        catch (Exception ex) { _txtSelfTestOutput.Text = $"Lỗi: {ex.Message}"; }
        finally
        {
            _btnRunSelfTest.Enabled = true;
            _btnRunUserTest.Enabled = true;
            _btnTestSelectedUser.Enabled = true;
        }
    }

    private void RefreshServiceBadges()
    {
        string state = ServiceInstaller.GetStatusText();
        bool isRunning = state == "Running";
        bool isInstalled = state != "Not Installed";

        _lblServiceBadge.Text = $"Service: {(state == "Running" ? "Đang chạy" : state == "Stopped" ? "Đã dừng" : state == "Not Installed" ? "Chưa cài đặt" : state)}";
        _lblServiceBadge.BackColor = isRunning ? ModernTheme.Success : (isInstalled ? ModernTheme.Warning : ModernTheme.TextMuted);

        _lblProtectionBadge.Text = _config.Enabled ? "Bảo vệ: ĐANG BẬT" : "Bảo vệ: TẠM TẮT";
        _lblProtectionBadge.BackColor = _config.Enabled ? ModernTheme.Primary : ModernTheme.Danger;

        _lblInstallerBadge.Text = _config.IsInstallerUnlockActive ? "Bộ cài: MỞ TẠM 15P" : "Bộ cài: Đang khóa";
        _lblInstallerBadge.BackColor = _config.IsInstallerUnlockActive ? ModernTheme.Warning : Color.FromArgb(51, 65, 85);

        _btnToggleProtection.Text = _config.Enabled ? "Tạm tắt chặn" : "Bật chặn ngay";
        _btnToggleProtection.BackColor = _config.Enabled ? ModernTheme.Warning : ModernTheme.Success;
        _btnHeaderInstall.Text = isInstalled ? "Cập nhật Service" : "Cài đặt Service";
        _btnHeaderStart.Enabled = isInstalled && !isRunning;
        _btnHeaderStop.Enabled = isInstalled && isRunning;
    }

    private void RefreshSystemInfo()
    {
        _lblInstallInfo.Text = $"Service: {(File.Exists(WebGuardPaths.InstalledExePath) ? "Đã cài" : "Chưa cài")} | Config: {(File.Exists(WebGuardPaths.ConfigPath) ? "OK" : "Chưa tạo")}";
    }

    private void RefreshLogs()
    {
        string path = _rbLogBlocked.Checked ? WebGuardPaths.BlockLogPath : WebGuardPaths.ServiceLogPath;
        try
        {
            var lines = BlockLogger.ReadTail(path, 250);
            _txtLogs.Text = lines.Count == 0 ? $"(Chưa có dữ liệu trong {path})" : string.Join(Environment.NewLine, lines);
            _txtLogs.SelectionStart = _txtLogs.TextLength;
            _txtLogs.ScrollToCaret();
        }
        catch (Exception ex) { _txtLogs.Text = $"Không đọc được log: {ex.Message}"; }
    }

    private void ClearCurrentLog()
    {
        string path = _rbLogBlocked.Checked ? WebGuardPaths.BlockLogPath : WebGuardPaths.ServiceLogPath;
        try { if (File.Exists(path)) File.WriteAllText(path, string.Empty); RefreshLogs(); ShowToast("Đã xóa log.", ModernTheme.Primary); }
        catch (Exception ex) { ShowToast(ex.Message, ModernTheme.Danger); }
    }

    private void OpenLogDirectory()
    {
        try { Directory.CreateDirectory(WebGuardPaths.LogDir); Process.Start(new ProcessStartInfo("explorer.exe", WebGuardPaths.LogDir) { UseShellExecute = true }); }
        catch (Exception ex) { ShowToast(ex.Message, ModernTheme.Danger); }
    }

    private void OnRefreshTimerTick()
    {
        RefreshServiceBadges();
        if (_currentPageIndex == 0) RefreshOverviewDashboard();
        if (_chkAutoRefreshLogs.Checked && _currentPageIndex == 5) RefreshLogs();
    }

    private static string? FindServiceExePath()
    {
        string sibling = Path.Combine(AppContext.BaseDirectory, "WebGuard.exe");
        if (File.Exists(sibling)) return sibling;
        if (File.Exists(WebGuardPaths.InstalledExePath)) return WebGuardPaths.InstalledExePath;
        return null;
    }

    private static Image? LoadEmbeddedDonateQr()
    {
        try
        {
            using Stream? stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("WebGuard.Manager.Assets.donate_qr.jpg");
            if (stream == null) return null;
            using Image img = Image.FromStream(stream);
            return new Bitmap(img);
        }
        catch { return null; }
    }

    private async void CopyWithFeedback(string value, string feedback)
    {
        try
        {
            Clipboard.SetText(value);
            _lblCopyFeedback.Text = feedback;
            await Task.Delay(2500);
            if (!IsDisposed && _lblCopyFeedback.Text == feedback) _lblCopyFeedback.Text = string.Empty;
        }
        catch (Exception ex) { ShowToast(ex.Message, ModernTheme.Danger); }
    }

    private static void OpenExternalUrl(string url)
    {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch (Exception ex) { MessageBox.Show(ex.Message); }
    }
}
