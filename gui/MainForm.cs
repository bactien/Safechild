using System.Diagnostics;
using System.Drawing;
using System.Security.Principal;
using WebGuard.Apps;
using WebGuard.Core;
using WebGuard.Service;
using WebGuard.SystemInfo;

namespace WebGuard.Manager;

public sealed partial class MainForm : Form
{
    private WebGuardConfig _config = new();
    private List<LocalUserInfo> _localUsers = new();
    private LocalUserInfo? _selectedUser;
    private bool _suppressEvents;

    // Navigation & Shell
    private readonly List<SidebarNavButton> _navButtons = new();
    private readonly List<Panel> _pages = new();
    private int _currentPageIndex;
    private DoubleBufferedPanel _pageHost = null!;
    private Label _lblPageTitle = null!;
    private Label _lblServiceBadge = null!;
    private Label _lblProtectionBadge = null!;
    private Label _lblInstallerBadge = null!;
    private Button _btnToggleProtection = null!;
    private Button _btnHeaderInstall = null!;
    private Button _btnHeaderStart = null!;
    private Button _btnHeaderStop = null!;

    // Inline Toast Banner
    private DoubleBufferedPanel _toastBanner = null!;
    private Label _lblToastText = null!;
    private int _toastSeq;

    // Page 0: Overview
    private ComboBox _cboOverviewProfile = null!;
    private Label _lblStatPcTime = null!;
    private Label _lblStatStudyGame = null!;
    private Label _lblStatBlocked = null!;
    private Label _lblStatInstallerUnlock = null!;
    private DoubleBufferedListView _lvTopApps = null!;

    // Page 1: Users & Profiles (Master-Detail)
    private RadioButton _rbModeAll = null!;
    private RadioButton _rbModeSpecific = null!;
    private CheckBox _chkAllowNonStandard = null!;
    private TextBox _txtUserSearch = null!;
    private DoubleBufferedListView _lvUsers = null!;
    private Panel _pnlNoStandardUserBanner = null!;
    private Panel _pnlAdminWarningBanner = null!;
    private Label _lblAdminWarningText = null!;

    // Master-Detail Right Panel
    private Label _lblDetailTitle = null!;
    private Label _lblDetailMeta = null!;
    private Label _lblDetailPolicyBadge = null!;
    private Label _lblDetailUsage = null!;
    private Button _btnDetailToggleManage = null!;
    private Button _btnDetailWhitelist = null!;
    private ComboBox _cboDetailPreset = null!;
    private TextBox _txtProfileDisplayName = null!;
    private CheckBox _chkProfileIncludeGlobal = null!;
    private CheckBox _chkProfileBlockInstallers = null!;
    private Button _btnDetailSaveProfile = null!;
    private Button _btnDetailGoWeb = null!;
    private Button _btnDetailGoApps = null!;
    private Button _btnDetailGoSched = null!;
    private Button _btnTestSelectedUser = null!;

    private readonly System.Windows.Forms.Timer _refreshTimer;

    internal int PageCount => _pages.Count;
    internal bool HasLoadedDonateQr => _donateQrPicture?.Image != null;

    public MainForm(bool loadLiveData = true)
    {
        Text = "Safechild (WebGuard Manager) — Quản lý kiểm soát trẻ em & chặn web theo User Windows";
        MinimumSize = new Size(1060, 720);
        Size = new Size(1220, 800);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = ModernTheme.CanvasBg;
        ForeColor = ModernTheme.TextPrimary;
        Font = new Font("Segoe UI", 9.5F, FontStyle.Regular);
        WindowDwmHelper.ApplyModernChrome(this);

        InitializeLayout();
        SelectPage(0);

        _refreshTimer = new System.Windows.Forms.Timer { Interval = 3000 };
        _refreshTimer.Tick += (_, _) => OnRefreshTimerTick();

        if (loadLiveData)
        {
            LoadConfigSafe();
            RefreshUsersList();
            SyncProfileSelectors();
            RefreshOverviewDashboard();
            RefreshDomainsList();
            RefreshAppsTab();
            RefreshScheduleTab();
            RefreshReportTable();
            RefreshProtectionAndDrives();
            RefreshSystemInfo();
            RefreshServiceBadges();
            RefreshLogs();
            _refreshTimer.Start();
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _refreshTimer.Stop();
            _refreshTimer.Dispose();
            _donateQrPicture?.Image?.Dispose();
        }
        base.Dispose(disposing);
    }

    private void InitializeLayout()
    {
        var shell = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 1,
            BackColor = ModernTheme.CanvasBg
        };
        shell.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 228));
        shell.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        shell.Controls.Add(BuildSidebarPanel(), 0, 0);

        // Right Workspace: Top Header + Toast + Page Stage
        var rightArea = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 3,
            Padding = new Padding(14, 12, 14, 12),
            BackColor = ModernTheme.CanvasBg
        };
        rightArea.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        rightArea.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        rightArea.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        rightArea.Controls.Add(BuildHeaderCard(), 0, 0);
        rightArea.Controls.Add(BuildToastBanner(), 0, 1);

        _pageHost = new DoubleBufferedPanel
        {
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 10, 0, 0),
            BackColor = ModernTheme.CanvasBg
        };

        var pages = new Panel[]
        {
            BuildOverviewPage(),
            BuildUsersAndProfilesPage(),
            BuildDomainsPage(),
            BuildAppsPage(),
            BuildSchedulePage(),
            BuildReportsAndLogsPage(),
            BuildSystemAndProtectionPage(),
            BuildHelpAndDonatePage()
        };

        foreach (var p in pages)
        {
            p.Dock = DockStyle.Fill;
            p.Visible = false;
            _pages.Add(p);
            _pageHost.Controls.Add(p);
        }

        rightArea.Controls.Add(_pageHost, 0, 2);
        shell.Controls.Add(rightArea, 1, 0);
        Controls.Add(shell);
        StyleAllListViews(this);
    }

    private Panel BuildSidebarPanel()
    {
        var sidebar = new DoubleBufferedPanel
        {
            Dock = DockStyle.Fill,
            BackColor = ModernTheme.SidebarBg,
            Padding = new Padding(0, 14, 0, 12)
        };

        var layout = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 3,
            BackColor = ModernTheme.SidebarBg
        };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        // Brand block
        var brand = new DoubleBufferedPanel
        {
            Dock = DockStyle.Top,
            Padding = new Padding(14, 4, 12, 16),
            AutoSize = true,
            BackColor = ModernTheme.SidebarBg
        };
        var brandGrid = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 1,
            AutoSize = true,
            BackColor = ModernTheme.SidebarBg
        };
        brandGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        brandGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        if (BrandAssets.LogoPng != null)
        {
            brandGrid.Controls.Add(new PictureBox
            {
                Image = BrandAssets.LogoPng,
                SizeMode = PictureBoxSizeMode.Zoom,
                Size = new Size(34, 34),
                Margin = new Padding(0, 2, 10, 0),
                BackColor = ModernTheme.SidebarBg
            }, 0, 0);
        }

        var brandFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, BackColor = ModernTheme.SidebarBg };
        brandFlow.Controls.Add(new Label
        {
            Text = "Safechild",
            Font = new Font("Segoe UI", 14.5F, FontStyle.Bold),
            ForeColor = Color.White,
            AutoSize = true
        });
        brandFlow.Controls.Add(new Label
        {
            Text = "Bảo vệ trẻ em • v1.0",
            Font = new Font("Segoe UI", 8.25F),
            ForeColor = Color.FromArgb(148, 163, 184),
            AutoSize = true,
            Margin = new Padding(1, 2, 0, 0)
        });
        brandGrid.Controls.Add(brandFlow, 1, 0);
        brand.Controls.Add(brandGrid);

        // Nav stack
        var navStack = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            AutoScroll = true,
            BackColor = ModernTheme.SidebarBg
        };

        var navItems = new (string Icon, string Title)[]
        {
            ("📊", "Tổng quan"),
            ("👥", "Người dùng & Hồ sơ"),
            ("🌐", "Website & Chống VPN"),
            ("🎮", "Ứng dụng (.exe)"),
            ("⏰", "Lịch & Thời gian"),
            ("📈", "Báo cáo & Nhật ký"),
            ("⚙️", "Hệ thống & Bảo vệ"),
            ("💙", "Trợ giúp & Donate")
        };

        for (int i = 0; i < navItems.Length; i++)
        {
            int pageIdx = i;
            var btn = new SidebarNavButton
            {
                IconGlyph = navItems[i].Icon,
                Text = navItems[i].Title,
                PageIndex = pageIdx
            };
            btn.Click += (_, _) => SelectPage(pageIdx);
            _navButtons.Add(btn);
            navStack.Controls.Add(btn);
        }

        // Bottom Lock App button
        var bottomBox = new DoubleBufferedPanel
        {
            Dock = DockStyle.Bottom,
            Padding = new Padding(12, 8, 12, 4),
            AutoSize = true,
            BackColor = ModernTheme.SidebarBg
        };
        var btnLockApp = new Button
        {
            Text = "🔒 Khóa ứng dụng ngay",
            Dock = DockStyle.Top,
            Height = 36,
            FlatStyle = FlatStyle.Flat,
            BackColor = ModernTheme.SidebarHover,
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 9F, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        btnLockApp.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
        btnLockApp.Click += (_, _) => LockApplicationNow();
        bottomBox.Controls.Add(btnLockApp);

        layout.Controls.Add(brand, 0, 0);
        layout.Controls.Add(navStack, 0, 1);
        layout.Controls.Add(bottomBox, 0, 2);
        sidebar.Controls.Add(layout);
        return sidebar;
    }

    private void SelectPage(int index)
    {
        if (index < 0 || index >= _pages.Count) return;
        _currentPageIndex = index;

        _pageHost.SuspendLayout();
        for (int i = 0; i < _pages.Count; i++)
        {
            _pages[i].Visible = (i == index);
            if (i < _navButtons.Count)
            {
                _navButtons[i].Selected = (i == index);
            }
        }
        _pageHost.ResumeLayout(true);

        if (_lblPageTitle != null && index < _navButtons.Count)
        {
            _lblPageTitle.Text = _navButtons[index].Text;
        }
    }

    private Panel BuildHeaderCard()
    {
        var card = CreateCardPanel();
        card.Dock = DockStyle.Top;
        card.Padding = new Padding(14, 10, 14, 10);
        card.AutoSize = true;

        var layout = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 2,
            AutoSize = true
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _lblPageTitle = new Label
        {
            Text = "Tổng quan",
            Font = new Font("Segoe UI", 14F, FontStyle.Bold),
            ForeColor = ModernTheme.TextPrimary,
            AutoSize = true,
            Margin = new Padding(0, 2, 0, 0)
        };

        var badgesPanel = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.LeftToRight,
            AutoSize = true,
            WrapContents = false,
            Margin = new Padding(0, 6, 0, 0)
        };
        _lblServiceBadge = CreateBadgeLabel("Service: ...", ModernTheme.Warning);
        _lblProtectionBadge = CreateBadgeLabel("Bảo vệ: ...", ModernTheme.Success);
        _lblInstallerBadge = CreateBadgeLabel("Bộ cài: Đang khóa", ModernTheme.Primary);
        badgesPanel.Controls.Add(_lblServiceBadge);
        badgesPanel.Controls.Add(_lblProtectionBadge);
        badgesPanel.Controls.Add(_lblInstallerBadge);

        var actionsPanel = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.LeftToRight,
            AutoSize = true,
            WrapContents = false,
            Anchor = AnchorStyles.Right | AnchorStyles.Top,
            Margin = new Padding(8, 0, 0, 0)
        };

        _btnToggleProtection = CreateButton("Tạm tắt chặn", ModernTheme.Warning, Color.White);
        _btnToggleProtection.Click += (_, _) => ToggleProtection();

        _btnHeaderInstall = CreateButton("Cài đặt Service", ModernTheme.Primary, Color.White);
        _btnHeaderInstall.Click += (_, _) => InstallServiceFromUi();

        _btnHeaderStart = CreateButton("Khởi động", ModernTheme.Success, Color.White);
        _btnHeaderStart.Click += (_, _) => RunServiceAction("khởi động", ServiceInstaller.Start);

        _btnHeaderStop = CreateButton("Dừng", ModernTheme.Danger, Color.White);
        _btnHeaderStop.Click += (_, _) => RunServiceAction("dừng", ServiceInstaller.Stop);

        actionsPanel.Controls.Add(_btnToggleProtection);
        actionsPanel.Controls.Add(_btnHeaderInstall);
        actionsPanel.Controls.Add(_btnHeaderStart);
        actionsPanel.Controls.Add(_btnHeaderStop);

        layout.Controls.Add(_lblPageTitle, 0, 0);
        layout.Controls.Add(actionsPanel, 1, 0);
        layout.Controls.Add(badgesPanel, 0, 1);
        layout.SetColumnSpan(badgesPanel, 2);

        card.Controls.Add(layout);
        return card;
    }

    private DoubleBufferedPanel BuildToastBanner()
    {
        _toastBanner = new DoubleBufferedPanel
        {
            Dock = DockStyle.Top,
            BackColor = ModernTheme.Success,
            Padding = new Padding(12, 6, 12, 6),
            Margin = new Padding(0, 8, 0, 0),
            AutoSize = true,
            Visible = false
        };
        _lblToastText = new Label
        {
            Text = string.Empty,
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 9F, FontStyle.Bold),
            AutoSize = true
        };
        _toastBanner.Controls.Add(_lblToastText);
        return _toastBanner;
    }

    private async void ShowToast(string message, Color bgColor)
    {
        int seq = ++_toastSeq;
        _toastBanner.BackColor = bgColor;
        _lblToastText.Text = message;
        _toastBanner.Visible = true;
        await Task.Delay(4000);
        if (!IsDisposed && _toastSeq == seq)
        {
            _toastBanner.Visible = false;
        }
    }

    private Panel BuildOverviewPage()
    {
        var page = new DoubleBufferedPanel();
        var layout = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var topBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 0, 0, 8) };
        topBar.Controls.Add(new Label { Text = "Hồ sơ đang xem:", AutoSize = true, Margin = new Padding(0, 6, 8, 0), Font = new Font("Segoe UI", 9.5F, FontStyle.Bold) });
        _cboOverviewProfile = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 280 };
        _cboOverviewProfile.SelectedIndexChanged += (_, _) => RefreshOverviewDashboard();
        var btnRefreshDash = CreateOutlineButton("Làm mới số liệu");
        btnRefreshDash.Margin = new Padding(8, 0, 0, 0);
        btnRefreshDash.Click += (_, _) => RefreshOverviewDashboard();
        topBar.Controls.Add(_cboOverviewProfile);
        topBar.Controls.Add(btnRefreshDash);

        var cardsGrid = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 4, RowCount = 1, AutoSize = true };
        for (int i = 0; i < 4; i++) cardsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));

        _lblStatPcTime = new Label { Text = "0 phút", Font = new Font("Segoe UI", 13.5F, FontStyle.Bold), ForeColor = ModernTheme.Primary, AutoSize = true };
        _lblStatStudyGame = new Label { Text = "0m / 0m", Font = new Font("Segoe UI", 13.5F, FontStyle.Bold), ForeColor = ModernTheme.Success, AutoSize = true };
        _lblStatBlocked = new Label { Text = "0 / 0 / 0", Font = new Font("Segoe UI", 13.5F, FontStyle.Bold), ForeColor = ModernTheme.Danger, AutoSize = true };
        _lblStatInstallerUnlock = new Label { Text = "Đang khóa", Font = new Font("Segoe UI", 12.5F, FontStyle.Bold), ForeColor = ModernTheme.Warning, AutoSize = true };

        cardsGrid.Controls.Add(CreateMetricCard("Sử dụng hôm nay / Còn lại", _lblStatPcTime), 0, 0);
        cardsGrid.Controls.Add(CreateMetricCard("Học tập / Trò chơi", _lblStatStudyGame), 1, 0);
        cardsGrid.Controls.Add(CreateMetricCard("Chặn Web / App / Cài đặt", _lblStatBlocked), 2, 0);
        cardsGrid.Controls.Add(CreateMetricCard("Chế độ bộ cài (15 phút)", _lblStatInstallerUnlock), 3, 0);

        var appsPanel = CreateCardPanel();
        appsPanel.Dock = DockStyle.Fill;
        appsPanel.Padding = new Padding(12);
        appsPanel.Margin = new Padding(0, 10, 0, 0);

        var appsLayout = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        appsLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        appsLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        appsLayout.Controls.Add(new Label { Text = "Top ứng dụng đã sử dụng hôm nay", Font = new Font("Segoe UI", 10.5F, FontStyle.Bold), AutoSize = true, Margin = new Padding(0, 0, 0, 6) }, 0, 0);

        _lvTopApps = new DoubleBufferedListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, BackColor = ModernTheme.CardBg };
        _lvTopApps.Columns.Add("Hồ sơ / User", 180);
        _lvTopApps.Columns.Add("Ứng dụng", 300);
        _lvTopApps.Columns.Add("Thời lượng hôm nay", 160);
        appsLayout.Controls.Add(_lvTopApps, 0, 1);
        appsPanel.Controls.Add(appsLayout);

        var quickRow = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 10, 0, 0) };
        var btnUnlock15 = CreateButton("Mở khóa bộ cài tạm thời (15 phút)", ModernTheme.Primary, Color.White);
        btnUnlock15.Click += (_, _) => GrantInstallerUnlock(15);
        var btnRelockInst = CreateOutlineButton("Khóa lại bộ cài ngay");
        btnRelockInst.Click += (_, _) => GrantInstallerUnlock(0);
        var btnEmergencyUnlock = CreateButton("Khẩn cấp: Mở khóa toàn bộ ổ đĩa", ModernTheme.Danger, Color.White);
        btnEmergencyUnlock.Click += (_, _) => EmergencyUnlockDrivesFromUi();
        quickRow.Controls.AddRange(new Control[] { btnUnlock15, btnRelockInst, btnEmergencyUnlock });

        layout.Controls.Add(topBar, 0, 0);
        layout.Controls.Add(cardsGrid, 0, 1);
        layout.Controls.Add(appsPanel, 0, 2);
        layout.Controls.Add(quickRow, 0, 3);
        page.Controls.Add(layout);
        return page;
    }

    private Panel BuildUsersAndProfilesPage()
    {
        var page = new DoubleBufferedPanel();
        var root = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        // Top mode card
        var modeCard = CreateCardPanel();
        modeCard.Dock = DockStyle.Top;
        modeCard.AutoSize = true;
        modeCard.Padding = new Padding(10);

        var modeFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
        var modeLine = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        _rbModeAll = new RadioButton { Text = "Tự động quản lý TẤT CẢ Standard User", AutoSize = true, Checked = true, Margin = new Padding(0, 3, 14, 0) };
        _rbModeSpecific = new RadioButton { Text = "Chỉ quản lý các tài khoản được chọn", AutoSize = true, Margin = new Padding(0, 3, 0, 0) };
        _chkAllowNonStandard = new CheckBox
        {
            Text = "Nâng cao: Cho phép chọn cả tài khoản phụ Admin / Guest (luôn bảo vệ tài khoản chính Anti-Lockout)",
            AutoSize = true,
            Enabled = false,
            ForeColor = Color.FromArgb(146, 64, 14),
            Margin = new Padding(4, 4, 0, 0)
        };

        _rbModeAll.CheckedChanged += (_, _) =>
        {
            if (_suppressEvents || !_rbModeAll.Checked) return;
            _config.Mode = TargetMode.AllStandardUsers;
            _config.AllowNonStandardTargets = false;
            _chkAllowNonStandard.Checked = false;
            _chkAllowNonStandard.Enabled = false;
            SaveConfigQuietAndRefreshUsers("Đã chuyển sang chế độ tự động quản lý tất cả Standard User.");
        };
        _rbModeSpecific.CheckedChanged += (_, _) =>
        {
            if (_suppressEvents || !_rbModeSpecific.Checked) return;
            _config.Mode = TargetMode.SpecificUsers;
            _chkAllowNonStandard.Enabled = true;
            SaveConfigQuietAndRefreshUsers("Đã chuyển sang chế độ chọn từng tài khoản cụ thể.");
        };
        _chkAllowNonStandard.CheckedChanged += (_, _) =>
        {
            if (_suppressEvents) return;
            _config.AllowNonStandardTargets = _chkAllowNonStandard.Checked;
            SaveConfigQuietAndRefreshUsers("Đã cập nhật tùy chọn nâng cao.");
        };

        modeLine.Controls.Add(_rbModeAll);
        modeLine.Controls.Add(_rbModeSpecific);
        modeFlow.Controls.Add(modeLine);
        modeFlow.Controls.Add(_chkAllowNonStandard);
        modeCard.Controls.Add(modeFlow);

        _pnlNoStandardUserBanner = new DoubleBufferedPanel
        {
            Dock = DockStyle.Top,
            BackColor = Color.FromArgb(254, 243, 199),
            Padding = new Padding(10, 6, 10, 6),
            Margin = new Padding(0, 6, 0, 0),
            AutoSize = true,
            Visible = false
        };
        var bannerFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        bannerFlow.Controls.Add(new Label
        {
            Text = "Máy chưa có tài khoản Standard User nào đang bật — bạn có thể bấm '+ Tạo Standard User' ngay bên dưới:",
            ForeColor = Color.FromArgb(146, 64, 14),
            AutoSize = true,
            Margin = new Padding(0, 4, 0, 0)
        });
        _pnlNoStandardUserBanner.Controls.Add(bannerFlow);

        _pnlAdminWarningBanner = new DoubleBufferedPanel
        {
            Dock = DockStyle.Top,
            BackColor = Color.FromArgb(254, 226, 226),
            Padding = new Padding(10, 6, 10, 6),
            Margin = new Padding(0, 6, 0, 0),
            AutoSize = true,
            Visible = false
        };
        _lblAdminWarningText = new Label { ForeColor = Color.FromArgb(153, 27, 27), AutoSize = true, MaximumSize = new Size(920, 0) };
        _pnlAdminWarningBanner.Controls.Add(_lblAdminWarningText);

        // Master-Detail 2-Column Split
        var split = new DoubleBufferedTableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 1,
            Margin = new Padding(0, 8, 0, 0)
        };
        split.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 46));
        split.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 54));

        // Left Master Column
        var leftCard = CreateCardPanel();
        leftCard.Dock = DockStyle.Fill;
        leftCard.Padding = new Padding(10);
        leftCard.Margin = new Padding(0, 0, 6, 0);

        var leftGrid = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        leftGrid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        leftGrid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var searchToolbar = new DoubleBufferedTableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 3, AutoSize = true, Margin = new Padding(0, 0, 0, 8) };
        searchToolbar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        searchToolbar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        searchToolbar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _txtUserSearch = new TextBox { Dock = DockStyle.Fill, PlaceholderText = "Tìm tài khoản hoặc SID..." };
        _txtUserSearch.TextChanged += (_, _) => RefreshUsersList();

        var btnNewStdUser = CreateButton("+ Tạo Standard User", ModernTheme.Success, Color.White);
        btnNewStdUser.Margin = new Padding(6, 0, 0, 0);
        btnNewStdUser.Click += (_, _) => CreateStandardUserFromUi();

        var btnRefreshUsers = CreateOutlineButton("↻");
        btnRefreshUsers.Margin = new Padding(4, 0, 0, 0);
        btnRefreshUsers.Click += (_, _) => RefreshUsersList();

        searchToolbar.Controls.Add(_txtUserSearch, 0, 0);
        searchToolbar.Controls.Add(btnNewStdUser, 1, 0);
        searchToolbar.Controls.Add(btnRefreshUsers, 2, 0);

        _lvUsers = new DoubleBufferedListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true,
            MultiSelect = false,
            ShowGroups = true,
            BackColor = ModernTheme.CardBg
        };
        _lvUsers.Columns.Add("Tài khoản", 130);
        _lvUsers.Columns.Add("Vai trò", 105);
        _lvUsers.Columns.Add("Hồ sơ", 120);
        _lvUsers.Columns.Add("Trạng thái", 135);
        _lvUsers.SelectedIndexChanged += (_, _) => OnSelectedUserChanged();

        leftGrid.Controls.Add(searchToolbar, 0, 0);
        leftGrid.Controls.Add(_lvUsers, 0, 1);
        leftCard.Controls.Add(leftGrid);

        // Right Detail Column
        var rightCard = CreateCardPanel();
        rightCard.Dock = DockStyle.Fill;
        rightCard.Padding = new Padding(14);
        rightCard.Margin = new Padding(6, 0, 0, 0);

        var detailFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            AutoScroll = true
        };

        _lblDetailTitle = new Label { Text = "Chọn 1 tài khoản bên trái", Font = new Font("Segoe UI", 12.5F, FontStyle.Bold), AutoSize = true };
        _lblDetailMeta = new Label { Text = "SID: ...", ForeColor = ModernTheme.TextMuted, AutoSize = true, Margin = new Padding(0, 2, 0, 6) };

        var detailStatusRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, 8) };
        _lblDetailPolicyBadge = CreateBadgeLabel("Trạng thái", ModernTheme.TextMuted);
        _lblDetailUsage = new Label { Text = "Hôm nay: 0 phút", AutoSize = true, ForeColor = ModernTheme.TextPrimary, Margin = new Padding(6, 4, 0, 0) };
        detailStatusRow.Controls.Add(_lblDetailPolicyBadge);
        detailStatusRow.Controls.Add(_lblDetailUsage);

        var toggleRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 2, 0, 10) };
        _btnDetailToggleManage = CreateButton("Bật quản lý user này", ModernTheme.Primary, Color.White);
        _btnDetailToggleManage.Click += (_, _) => ToggleManageSelectedUserOneClick();
        _btnDetailWhitelist = CreateOutlineButton("Thêm / Bỏ Whitelist");
        _btnDetailWhitelist.Margin = new Padding(8, 0, 0, 0);
        _btnDetailWhitelist.Click += (_, _) => ToggleWhitelistSelectedUser();
        toggleRow.Controls.Add(_btnDetailToggleManage);
        toggleRow.Controls.Add(_btnDetailWhitelist);

        // Age Preset Row
        detailFlow.Controls.Add(_lblDetailTitle);
        detailFlow.Controls.Add(_lblDetailMeta);
        detailFlow.Controls.Add(detailStatusRow);
        detailFlow.Controls.Add(toggleRow);

        detailFlow.Controls.Add(new Label { Text = "Mẫu cấu hình độ tuổi (Preset):", Font = new Font("Segoe UI", 9.5F, FontStyle.Bold), AutoSize = true, Margin = new Padding(0, 4, 0, 4) });
        var presetRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, 10) };
        _cboDetailPreset = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 310 };
        foreach (var opt in AgePresetHelper.Options) _cboDetailPreset.Items.Add(opt);
        _cboDetailPreset.SelectedIndex = 3;
        var btnApplyPreset = CreateOutlineButton("Áp dụng mẫu");
        btnApplyPreset.Margin = new Padding(6, 0, 0, 0);
        btnApplyPreset.Click += (_, _) => ApplyAgePresetToSelectedUser();
        presetRow.Controls.Add(_cboDetailPreset);
        presetRow.Controls.Add(btnApplyPreset);
        detailFlow.Controls.Add(presetRow);

        // Profile fields
        detailFlow.Controls.Add(new Label { Text = "Tên hiển thị Hồ sơ:", AutoSize = true, Margin = new Padding(0, 2, 0, 2) });
        _txtProfileDisplayName = new TextBox { Width = 310, Margin = new Padding(0, 0, 0, 8) };
        detailFlow.Controls.Add(_txtProfileDisplayName);

        _chkProfileIncludeGlobal = new PillToggleSwitch { Text = "Kế thừa danh sách Website chặn chung", Checked = true, Width = 360, Margin = new Padding(0, 2, 0, 6) };
        _chkProfileBlockInstallers = new PillToggleSwitch { Text = "Chặn chạy bộ cài mới (.msi / setup từ Downloads, Temp)", Width = 440, Margin = new Padding(0, 0, 0, 12) };
        detailFlow.Controls.Add(_chkProfileIncludeGlobal);
        detailFlow.Controls.Add(_chkProfileBlockInstallers);

        var saveRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, 12) };
        _btnDetailSaveProfile = CreateButton("Lưu Hồ sơ & Áp dụng ngay", ModernTheme.Success, Color.White);
        _btnDetailSaveProfile.Click += (_, _) => SaveSelectedUserProfileFromDetail();
        _btnTestSelectedUser = CreateButton("Test chặn (test-user)", ModernTheme.Primary, Color.White);
        _btnTestSelectedUser.Margin = new Padding(8, 0, 0, 0);
        _btnTestSelectedUser.Click += async (_, _) => await TestSelectedUserFromTabAsync();
        saveRow.Controls.Add(_btnDetailSaveProfile);
        saveRow.Controls.Add(_btnTestSelectedUser);
        detailFlow.Controls.Add(saveRow);

        // Quick Jump Links to synced pages
        detailFlow.Controls.Add(new Label { Text = "Đi nhanh tới cấu hình riêng của tài khoản này:", ForeColor = ModernTheme.TextMuted, AutoSize = true, Margin = new Padding(0, 4, 0, 4) });
        var jumpRow = new FlowLayoutPanel { AutoSize = true, WrapContents = true };
        _btnDetailGoWeb = CreateOutlineButton("🌐 Website của user này");
        _btnDetailGoWeb.Click += (_, _) => JumpToUserPage(2, _cboWebScope);
        _btnDetailGoApps = CreateOutlineButton("🎮 Ứng dụng (.exe)");
        _btnDetailGoApps.Click += (_, _) => JumpToUserPage(3, _cboAppProfile);
        _btnDetailGoSched = CreateOutlineButton("⏰ Lịch & Thời gian");
        _btnDetailGoSched.Click += (_, _) => JumpToUserPage(4, _cboSchedProfile);
        jumpRow.Controls.AddRange(new Control[] { _btnDetailGoWeb, _btnDetailGoApps, _btnDetailGoSched });
        detailFlow.Controls.Add(jumpRow);

        rightCard.Controls.Add(detailFlow);

        split.Controls.Add(leftCard, 0, 0);
        split.Controls.Add(rightCard, 1, 0);

        root.Controls.Add(modeCard, 0, 0);
        root.Controls.Add(_pnlNoStandardUserBanner, 0, 1);
        root.Controls.Add(_pnlAdminWarningBanner, 0, 2);
        root.Controls.Add(split, 0, 3);
        page.Controls.Add(root);
        return page;
    }

    private void LoadConfigSafe()
    {
        try
        {
            _config = File.Exists(WebGuardPaths.ConfigPath)
                ? WebGuardConfig.LoadOrCreate(hardenAcl: false)
                : new WebGuardConfig();
            _config.Normalize();
        }
        catch
        {
            _config = new WebGuardConfig();
        }

        _suppressEvents = true;
        _rbModeAll.Checked = !string.Equals(_config.Mode, TargetMode.SpecificUsers, StringComparison.OrdinalIgnoreCase);
        _rbModeSpecific.Checked = !_rbModeAll.Checked;
        _chkAllowNonStandard.Enabled = _rbModeSpecific.Checked;
        _chkAllowNonStandard.Checked = _rbModeSpecific.Checked && _config.AllowNonStandardTargets;

        _numProxyPort.Value = Math.Clamp(_config.ProxyPort, 1024, 65535);
        _txtTcpPorts.Text = string.Join(", ", _config.BlockedTcpPorts);
        _txtUdpPorts.Text = string.Join(", ", _config.BlockedUdpPorts);
        _chkBlockVpnPorts.Checked = _config.BlockVpnPorts;
        if (_config.BlockedDomains.Count > 0)
        {
            _txtTestDomain.Text = _config.BlockedDomains[0];
        }
        _suppressEvents = false;
    }

    private void RefreshUsersList()
    {
        try
        {
            _localUsers = UserResolver.GetLocalUsers().ToList();
        }
        catch (Exception ex)
        {
            ShowToast($"Không thể đọc tài khoản Windows: {ex.Message}", ModernTheme.Danger);
            return;
        }

        string callerSid = WindowsIdentity.GetCurrent().User?.Value ?? string.Empty;
        var effectiveTargets = UserResolver.ResolveTargetUsers(_config, callerSid);
        var whitelistSet = new HashSet<string>(_config.WhitelistedUsers, StringComparer.OrdinalIgnoreCase);
        string search = _txtUserSearch.Text.Trim();
        string? prevSelectedSid = _selectedUser?.Sid;

        _pnlNoStandardUserBanner.Visible = !_localUsers.Any(u => !u.IsAdmin && !u.IsBuiltInSystem && u.Enabled);
        var adminWarnings = UserResolver.GetAdminTargetWarnings(_config);
        _pnlAdminWarningBanner.Visible = adminWarnings.Count > 0;
        _lblAdminWarningText.Text = string.Join("\r\n", adminWarnings);

        string? prevTestUser = _cboTestUser.SelectedItem?.ToString();
        _cboTestUser.Items.Clear();
        foreach (var u in _localUsers.Where(u => u.Enabled))
        {
            _cboTestUser.Items.Add(u.Username);
        }
        if (prevTestUser != null && _cboTestUser.Items.Contains(prevTestUser)) _cboTestUser.SelectedItem = prevTestUser;
        else if (_cboTestUser.Items.Count > 0) _cboTestUser.SelectedIndex = 0;

        _suppressEvents = true;
        _lvUsers.BeginUpdate();
        _lvUsers.Items.Clear();
        _lvUsers.Groups.Clear();

        var grpManaged = new ListViewGroup("Đang quản lý / Chặn");
        var grpAvailable = new ListViewGroup("Chưa áp dụng (Standard User khả dụng)");
        var grpProtected = new ListViewGroup("Tài khoản chính được bảo vệ (Anti-Lockout)");
        var grpSystem = new ListViewGroup("Hệ thống / Admin khác");
        _lvUsers.Groups.AddRange(new[] { grpManaged, grpAvailable, grpProtected, grpSystem });

        ListViewItem? itemToSelect = null;

        foreach (var u in _localUsers)
        {
            if (!string.IsNullOrEmpty(search) &&
                !u.Username.Contains(search, StringComparison.OrdinalIgnoreCase) &&
                !u.Sid.Contains(search, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool isPrimary = IsPrimaryOrCurrentAdmin(u, callerSid);
            bool isWhitelisted = whitelistSet.Contains(u.Username) || whitelistSet.Contains(u.Sid);
            bool isBlocked = effectiveTargets.ContainsKey(u.Sid);
            var profile = _config.FindProfileForSid(u.Sid, u.Username);

            string role = u.IsAdmin ? (isPrimary ? "Admin (Chính)" : "Administrator") : (u.IsBuiltInSystem ? "System" : "StandardUser");
            string status = isBlocked
                ? (u.IsAdmin ? "Đang chặn (Admin phụ)" : "Đang quản lý")
                : isPrimary
                    ? "Miễn chặn (Chính)"
                    : isWhitelisted ? "Whitelist" : (!u.Enabled ? "Đã khóa" : "Chưa bật");

            ListViewGroup targetGroup = isBlocked
                ? grpManaged
                : isPrimary
                    ? grpProtected
                    : (!u.IsAdmin && !u.IsBuiltInSystem && u.Enabled && !isWhitelisted)
                        ? grpAvailable
                        : grpSystem;

            var item = new ListViewItem(u.Username, targetGroup) { Tag = u };
            item.SubItems.Add(role);
            item.SubItems.Add(profile != null ? profile.DisplayName : "—");
            item.SubItems.Add(status);

            if (isBlocked)
            {
                item.BackColor = u.IsAdmin ? Color.FromArgb(254, 243, 199) : Color.FromArgb(254, 242, 242);
                item.ForeColor = u.IsAdmin ? Color.FromArgb(146, 64, 14) : Color.FromArgb(153, 27, 27);
            }
            else if (isPrimary)
            {
                item.BackColor = Color.FromArgb(236, 253, 245);
                item.ForeColor = Color.FromArgb(6, 95, 70);
            }

            _lvUsers.Items.Add(item);
            if (!string.IsNullOrEmpty(prevSelectedSid) && u.Sid.Equals(prevSelectedSid, StringComparison.OrdinalIgnoreCase))
            {
                itemToSelect = item;
            }
        }

        if (itemToSelect == null && _lvUsers.Items.Count > 0)
        {
            itemToSelect = _lvUsers.Items[0];
        }
        if (itemToSelect != null)
        {
            itemToSelect.Selected = true;
            _selectedUser = itemToSelect.Tag as LocalUserInfo;
        }

        _lvUsers.EndUpdate();
        _suppressEvents = false;
        RenderSelectedUserDetail();
    }

    private void OnSelectedUserChanged()
    {
        if (_suppressEvents || _lvUsers.SelectedItems.Count == 0) return;
        _selectedUser = _lvUsers.SelectedItems[0].Tag as LocalUserInfo;
        RenderSelectedUserDetail();
    }

    private void RenderSelectedUserDetail()
    {
        if (_selectedUser == null)
        {
            _lblDetailTitle.Text = "Chưa chọn tài khoản";
            return;
        }

        var u = _selectedUser;
        string callerSid = WindowsIdentity.GetCurrent().User?.Value ?? string.Empty;
        bool isPrimary = IsPrimaryOrCurrentAdmin(u, callerSid);
        bool isProtectedSys = u.Sid.EndsWith("-500", StringComparison.Ordinal) || u.Sid.EndsWith("-503", StringComparison.Ordinal) || u.Sid.EndsWith("-504", StringComparison.Ordinal);
        bool isBlocked = UserResolver.ResolveTargetUsers(_config, callerSid).ContainsKey(u.Sid);
        var profile = _config.FindProfileForSid(u.Sid, u.Username);
        int usedMin = new UsageTracker().GetUsedPcMinutesToday(u.Sid);

        _lblDetailTitle.Text = $"{u.Username} {(profile != null ? $"({profile.DisplayName})" : "")}";
        _lblDetailMeta.Text = $"SID: {u.Sid}  •  Vai trò: {(u.IsAdmin ? "Administrator" : u.IsBuiltInSystem ? "System" : "Standard User")}";
        _lblDetailPolicyBadge.Text = isBlocked ? "ĐANG QUẢN LÝ & CHẶN" : isPrimary ? "BẢO VỆ ANTI-LOCKOUT" : "KHÔNG BỊ CHẶN";
        _lblDetailPolicyBadge.BackColor = isBlocked ? ModernTheme.Danger : isPrimary ? ModernTheme.Success : ModernTheme.TextMuted;
        _lblDetailUsage.Text = $"Sử dụng hôm nay: {usedMin} phút";

        bool canToggle = !isPrimary && !isProtectedSys;
        _btnDetailToggleManage.Enabled = canToggle;
        _btnDetailToggleManage.Text = isBlocked ? "Tắt quản lý user này" : "Bật quản lý user này";
        _btnDetailToggleManage.BackColor = isBlocked ? ModernTheme.Warning : ModernTheme.Primary;

        _btnDetailWhitelist.Enabled = !isPrimary && !isProtectedSys;
        bool isWhitelisted = _config.WhitelistedUsers.Any(w => w.Equals(u.Username, StringComparison.OrdinalIgnoreCase) || w.Equals(u.Sid, StringComparison.OrdinalIgnoreCase));
        _btnDetailWhitelist.Text = isWhitelisted ? "Bỏ Whitelist" : "Thêm Whitelist";

        _txtProfileDisplayName.Text = profile?.DisplayName ?? u.Username;
        _chkProfileIncludeGlobal.Checked = profile?.IncludeGlobalDomains ?? true;
        _chkProfileBlockInstallers.Checked = profile?.BlockNewInstallers ?? false;

        string presetKey = profile?.AgePreset ?? AgePresetHelper.Custom;
        for (int i = 0; i < _cboDetailPreset.Items.Count; i++)
        {
            if (((AgePresetHelper.PresetOption)_cboDetailPreset.Items[i]!).Key.Equals(presetKey, StringComparison.OrdinalIgnoreCase))
            {
                _cboDetailPreset.SelectedIndex = i;
                break;
            }
        }

        bool hasProfile = profile != null;
        _btnDetailGoWeb.Enabled = hasProfile;
        _btnDetailGoApps.Enabled = hasProfile;
        _btnDetailGoSched.Enabled = hasProfile;
    }

    private ChildProfile EnsureProfileForUser(LocalUserInfo user)
    {
        var profile = _config.Profiles.FirstOrDefault(p =>
            p.TargetSid.Equals(user.Sid, StringComparison.OrdinalIgnoreCase) ||
            p.Username.Equals(user.Username, StringComparison.OrdinalIgnoreCase));

        if (profile == null)
        {
            profile = new ChildProfile
            {
                DisplayName = string.IsNullOrWhiteSpace(_txtProfileDisplayName.Text) ? user.Username : _txtProfileDisplayName.Text.Trim(),
                Username = user.Username,
                TargetSid = user.Sid,
                Enabled = true,
                IncludeGlobalDomains = _chkProfileIncludeGlobal.Checked,
                BlockNewInstallers = _chkProfileBlockInstallers.Checked
            };
            _config.Profiles.Add(profile);
        }
        return profile;
    }

    private void ToggleManageSelectedUserOneClick()
    {
        if (_selectedUser == null) return;
        var u = _selectedUser;
        string callerSid = WindowsIdentity.GetCurrent().User?.Value ?? string.Empty;
        bool isCurrentlyBlocked = UserResolver.ResolveTargetUsers(_config, callerSid).ContainsKey(u.Sid);

        if (!isCurrentlyBlocked)
        {
            if (u.IsAdmin || u.IsBuiltInSystem)
            {
                _config.Mode = TargetMode.SpecificUsers;
                _config.AllowNonStandardTargets = true;
            }
            else if (!string.Equals(_config.Mode, TargetMode.SpecificUsers, StringComparison.OrdinalIgnoreCase) &&
                     _localUsers.Count(x => !x.IsAdmin && !x.IsBuiltInSystem && x.Enabled) > 1)
            {
                // Keep current mode if AllStandardUsers already covers it
            }

            if (string.Equals(_config.Mode, TargetMode.SpecificUsers, StringComparison.OrdinalIgnoreCase) &&
                !_config.TargetUsers.Contains(u.Username, StringComparer.OrdinalIgnoreCase))
            {
                _config.TargetUsers.Add(u.Username);
            }
            _config.WhitelistedUsers.RemoveAll(w => w.Equals(u.Username, StringComparison.OrdinalIgnoreCase) || w.Equals(u.Sid, StringComparison.OrdinalIgnoreCase));
            var profile = EnsureProfileForUser(u);
            profile.Enabled = true;

            SaveConfigQuietAndRefreshUsers($"Đã bật quản lý & tạo hồ sơ cho '{u.Username}'.");
        }
        else
        {
            if (string.Equals(_config.Mode, TargetMode.AllStandardUsers, StringComparison.OrdinalIgnoreCase))
            {
                _config.WhitelistedUsers.Add(u.Username);
            }
            else
            {
                _config.TargetUsers.RemoveAll(t => t.Equals(u.Username, StringComparison.OrdinalIgnoreCase) || t.Equals(u.Sid, StringComparison.OrdinalIgnoreCase));
            }
            SaveConfigQuietAndRefreshUsers($"Đã tắt quản lý đối với '{u.Username}'.");
        }
    }

    private void ApplyAgePresetToSelectedUser()
    {
        if (_selectedUser == null) return;
        string presetKey = (_cboDetailPreset.SelectedItem as AgePresetHelper.PresetOption)?.Key ?? AgePresetHelper.Custom;
        var profile = EnsureProfileForUser(_selectedUser);
        AgePresetHelper.ApplyPreset(profile, presetKey);
        SaveConfigQuietAndRefreshUsers($"Đã áp dụng mẫu '{AgePresetHelper.GetDisplayLabel(presetKey)}' cho '{profile.DisplayName}'.");
    }

    private void SaveSelectedUserProfileFromDetail()
    {
        if (_selectedUser == null) return;
        var profile = EnsureProfileForUser(_selectedUser);
        profile.DisplayName = string.IsNullOrWhiteSpace(_txtProfileDisplayName.Text) ? _selectedUser.Username : _txtProfileDisplayName.Text.Trim();
        profile.Username = _selectedUser.Username;
        profile.TargetSid = _selectedUser.Sid;
        profile.IncludeGlobalDomains = _chkProfileIncludeGlobal.Checked;
        profile.BlockNewInstallers = _chkProfileBlockInstallers.Checked;
        profile.Enabled = true;

        SaveConfigQuietAndRefreshUsers($"Đã lưu hồ sơ '{profile.DisplayName}' và áp dụng ngay.");
    }

    private void SaveConfigQuietAndRefreshUsers(string toastMsg)
    {
        try
        {
            _config.Save(hardenAcl: true);
            ServiceInstaller.TrySendReload();
            LoadConfigSafe();
            RefreshUsersList();
            SyncProfileSelectors();
            RefreshServiceBadges();
            RefreshOverviewDashboard();
            ShowToast(toastMsg, ModernTheme.Success);
        }
        catch (Exception ex)
        {
            ShowToast($"Lỗi lưu cấu hình: {ex.Message}", ModernTheme.Danger);
        }
    }

    private void CreateStandardUserFromUi()
    {
        using var dlg = new CreateStandardUserDialog();
        if (dlg.ShowDialog(this) != DialogResult.OK || dlg.CreatedUser == null || dlg.CreatedProfile == null)
        {
            return;
        }

        _config.Profiles.Add(dlg.CreatedProfile);
        if (string.Equals(_config.Mode, TargetMode.SpecificUsers, StringComparison.OrdinalIgnoreCase) &&
            !_config.TargetUsers.Contains(dlg.CreatedUser.Username, StringComparer.OrdinalIgnoreCase))
        {
            _config.TargetUsers.Add(dlg.CreatedUser.Username);
        }

        _selectedUser = dlg.CreatedUser;
        SaveConfigQuietAndRefreshUsers($"Đã tạo Standard User '{dlg.CreatedUser.Username}' và kích hoạt hồ sơ '{dlg.CreatedProfile.DisplayName}'!");
    }

    private void JumpToUserPage(int pageIndex, ComboBox targetCombo)
    {
        if (_selectedUser == null) return;
        var profile = _config.FindProfileForSid(_selectedUser.Sid, _selectedUser.Username);
        if (profile == null) return;

        for (int i = 0; i < targetCombo.Items.Count; i++)
        {
            if (((ProfileComboItem)targetCombo.Items[i]!).Profile?.TargetSid.Equals(profile.TargetSid, StringComparison.OrdinalIgnoreCase) == true)
            {
                targetCombo.SelectedIndex = i;
                break;
            }
        }
        SelectPage(pageIndex);
    }

    private void LockApplicationNow()
    {
        if (!PasswordProtection.IsPasswordSet(_config.AdminPasswordHash))
        {
            using var setup = new LoginDialog(LoginDialogMode.FirstRunOnboarding, _config);
            if (setup.ShowDialog(this) != DialogResult.OK || !PasswordProtection.IsPasswordSet(_config.AdminPasswordHash))
            {
                return;
            }
            RefreshProtectionAndDrives();
        }

        Hide();
        using var unlock = new LoginDialog(LoginDialogMode.Unlock, _config);
        if (unlock.ShowDialog() == DialogResult.OK)
        {
            Show();
            Activate();
        }
        else
        {
            Close();
        }
    }

    private bool IsPrimaryOrCurrentAdmin(LocalUserInfo user, string callerSid)
    {
        return (!string.IsNullOrWhiteSpace(_config.PrimaryAdminUser) &&
                (user.Username.Equals(_config.PrimaryAdminUser, StringComparison.OrdinalIgnoreCase) ||
                 user.Sid.Equals(_config.PrimaryAdminUser, StringComparison.OrdinalIgnoreCase))) ||
               (user.IsAdmin && user.Sid.Equals(callerSid, StringComparison.OrdinalIgnoreCase));
    }

    private void ToggleWhitelistSelectedUser()
    {
        if (_selectedUser == null) return;
        bool exists = _config.WhitelistedUsers.Any(w => w.Equals(_selectedUser.Username, StringComparison.OrdinalIgnoreCase) || w.Equals(_selectedUser.Sid, StringComparison.OrdinalIgnoreCase));
        if (exists)
        {
            _config.WhitelistedUsers.RemoveAll(w => w.Equals(_selectedUser.Username, StringComparison.OrdinalIgnoreCase) || w.Equals(_selectedUser.Sid, StringComparison.OrdinalIgnoreCase));
        }
        else
        {
            _config.WhitelistedUsers.Add(_selectedUser.Username);
        }
        SaveConfigQuietAndRefreshUsers(exists ? $"Đã bỏ '{_selectedUser.Username}' khỏi Whitelist." : $"Đã thêm '{_selectedUser.Username}' vào Whitelist.");
    }

    private async Task TestSelectedUserFromTabAsync()
    {
        string username = _selectedUser?.Username ?? (_cboTestUser.SelectedItem?.ToString() ?? Environment.UserName);
        string domain = _config.BlockedDomains.FirstOrDefault() ?? "facebook.com";
        if (_cboTestUser.Items.Contains(username)) _cboTestUser.SelectedItem = username;
        _txtTestDomain.Text = domain;

        SelectPage(6); // Hệ thống & Bảo vệ
        await RunCliToConsoleAsync($"test-user \"{username}\" \"{domain}\"");
    }

    private void RefreshOverviewDashboard()
    {
        var today = new UsageTracker().GetTodaySnapshot();
        var selectedProfile = GetSelectedComboProfile(_cboOverviewProfile);

        int totalSec = 0, studySec = 0, gameSec = 0, webBlk = 0, appBlk = 0, instBlk = 0;
        var topApps = new List<(string User, string App, int Sec)>();

        foreach (var p in today.Profiles.Values)
        {
            if (selectedProfile != null && !p.Sid.Equals(selectedProfile.TargetSid, StringComparison.OrdinalIgnoreCase)) continue;
            totalSec += p.TotalPcSeconds;
            if (p.CategorySeconds.TryGetValue(AppGroup.Study, out int st)) studySec += st;
            if (p.CategorySeconds.TryGetValue(AppGroup.Game, out int gm)) gameSec += gm;
            webBlk += p.WebBlockedCount;
            appBlk += p.AppBlockedCount;
            instBlk += p.InstallerBlockedCount;
            foreach (var app in p.AppSeconds) topApps.Add((p.Username, app.Key, app.Value));
        }

        string remainText = "Không giới hạn";
        if (selectedProfile != null)
        {
            var eval = ScheduleEvaluator.Evaluate(selectedProfile, DateTime.Now, totalSec / 60);
            if (eval.ScheduleEnabled && eval.DailyMaxMinutes > 0) remainText = $"Còn {eval.RemainingMinutes}p";
        }

        _lblStatPcTime.Text = $"{totalSec / 60} phút ({remainText})";
        _lblStatStudyGame.Text = $"{studySec / 60}p / {gameSec / 60}p";
        _lblStatBlocked.Text = $"{webBlk} / {appBlk} / {instBlk}";
        _lblStatInstallerUnlock.Text = _config.IsInstallerUnlockActive
            ? $"Đang mở ({Math.Max(1, (int)Math.Ceiling((_config.UnlockInstallersUntilUtc!.Value - DateTime.UtcNow).TotalMinutes))}p)"
            : "Đang khóa";

        _lvTopApps.BeginUpdate();
        _lvTopApps.Items.Clear();
        foreach (var row in topApps.OrderByDescending(x => x.Sec).Take(10))
        {
            var item = new ListViewItem(row.User);
            item.SubItems.Add(row.App);
            item.SubItems.Add($"{row.Sec / 60} phút ({row.Sec % 60}s)");
            _lvTopApps.Items.Add(item);
        }
        _lvTopApps.EndUpdate();
    }

    private void GrantInstallerUnlock(int minutes)
    {
        try
        {
            _config.UnlockInstallersUntilUtc = minutes > 0 ? DateTime.UtcNow.AddMinutes(minutes) : null;
            _config.Save(hardenAcl: true);
            ServiceInstaller.TrySendReload();
            RefreshServiceBadges();
            RefreshOverviewDashboard();
            ShowToast(minutes > 0 ? $"Đã mở khóa chạy bộ cài trong {minutes} phút." : "Đã khóa lại bộ cài ngay lập tức.", ModernTheme.Primary);
        }
        catch (Exception ex) { ShowToast($"Lỗi: {ex.Message}", ModernTheme.Danger); }
    }

    private void EmergencyUnlockDrivesFromUi()
    {
        if (MessageBox.Show("Mở khóa khẩn cấp toàn bộ ổ đĩa dữ liệu đang bị khóa?", "Xác nhận", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
        try
        {
            int count = new DriveLocker(new BlockLogger()).EmergencyUnlockAll();
            foreach (var p in _config.Profiles) p.LockedDrives.Clear();
            _config.Save(hardenAcl: true);
            ServiceInstaller.TrySendReload();
            RefreshProtectionAndDrives();
            ShowToast($"Đã gỡ {count} quy tắc khóa ổ đĩa thành công.", ModernTheme.Success);
        }
        catch (Exception ex) { ShowToast($"Lỗi mở khóa ổ đĩa: {ex.Message}", ModernTheme.Danger); }
    }

    private static void StyleAllListViews(Control root)
    {
        foreach (Control c in root.Controls)
        {
            if (c is ListView lv)
            {
                GdiPathHelper.StyleListView(lv, 32);
            }
            if (c.HasChildren)
            {
                StyleAllListViews(c);
            }
        }
    }

    private static RoundedCardPanel CreateCardPanel() => new() { CornerRadius = 12, Padding = new Padding(12) };

    private static Panel CreateMetricCard(string title, Label valueLabel)
    {
        var card = CreateCardPanel();
        card.Dock = DockStyle.Fill;
        card.Margin = new Padding(0, 0, 8, 0);
        card.Padding = new Padding(14, 12, 14, 10);
        card.TopAccentColor = valueLabel.ForeColor == ModernTheme.TextPrimary ? ModernTheme.Primary : valueLabel.ForeColor;
        var stack = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, BackColor = ModernTheme.CardBg };
        stack.Controls.Add(new Label { Text = title, ForeColor = ModernTheme.TextMuted, Font = new Font("Segoe UI", 8.75F), AutoSize = true, Margin = new Padding(0, 2, 0, 4) });
        stack.Controls.Add(valueLabel);
        card.Controls.Add(stack);
        return card;
    }

    private static Label CreateBadgeLabel(string text, Color bg) => new()
    {
        Text = text,
        BackColor = bg,
        ForeColor = Color.White,
        Font = new Font("Segoe UI", 8.5F, FontStyle.Bold),
        AutoSize = true,
        Padding = new Padding(10, 4, 10, 4),
        Margin = new Padding(0, 0, 8, 0)
    };

    private static Button CreateButton(string text, Color bg, Color fg)
    {
        var variant = ModernButtonVariant.Primary;
        if (bg == ModernTheme.Success) variant = ModernButtonVariant.Success;
        else if (bg == ModernTheme.Danger) variant = ModernButtonVariant.Danger;
        else if (bg == ModernTheme.Warning) variant = ModernButtonVariant.Warning;

        return new ModernButton
        {
            Text = text,
            Variant = variant,
            Margin = new Padding(0, 0, 6, 0)
        };
    }

    private static Button CreateOutlineButton(string text)
    {
        return new ModernButton
        {
            Text = text,
            Variant = ModernButtonVariant.Ghost,
            Margin = new Padding(0, 0, 6, 0)
        };
    }
}
