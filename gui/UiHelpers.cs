using System.Drawing;
using System.Drawing.Drawing2D;
using System.Reflection;
using System.Runtime.InteropServices;
using WebGuard.Core;

namespace WebGuard.Manager;

public static class ModernTheme
{
    public static readonly Color SidebarBg = Color.FromArgb(11, 18, 32);        // #0B1220
    public static readonly Color SidebarHover = Color.FromArgb(26, 36, 56);     // #1A2438
    public static readonly Color SidebarActive = Color.FromArgb(30, 41, 59);    // #1E293B
    public static readonly Color SidebarAccent = Color.FromArgb(59, 130, 246);  // #3B82F6
    public static readonly Color SidebarText = Color.FromArgb(203, 213, 225);   // #CBD5E1
    public static readonly Color SidebarTextActive = Color.White;

    public static readonly Color CanvasBg = Color.FromArgb(248, 250, 252);      // #F8FAFC
    public static readonly Color CardBg = Color.White;
    public static readonly Color SurfaceMuted = Color.FromArgb(241, 245, 249);  // #F1F5F9
    public static readonly Color Border = Color.FromArgb(226, 232, 240);        // #E2E8F0
    public static readonly Color TextPrimary = Color.FromArgb(15, 23, 42);      // #0F172A
    public static readonly Color TextMuted = Color.FromArgb(100, 116, 139);     // #64748B

    public static readonly Color Primary = Color.FromArgb(37, 99, 235);         // #2563EB
    public static readonly Color PrimaryHover = Color.FromArgb(29, 78, 216);    // #1D4ED8
    public static readonly Color PrimarySoft = Color.FromArgb(239, 246, 255);   // #EFF6FF
    public static readonly Color Success = Color.FromArgb(16, 185, 129);        // #10B981
    public static readonly Color SuccessDark = Color.FromArgb(5, 150, 105);     // #059669
    public static readonly Color SuccessSoft = Color.FromArgb(236, 253, 245);   // #ECFDF5
    public static readonly Color Warning = Color.FromArgb(217, 119, 6);         // #D97706
    public static readonly Color WarningSoft = Color.FromArgb(255, 251, 235);   // #FFFBEB
    public static readonly Color Danger = Color.FromArgb(220, 38, 38);          // #DC2626
    public static readonly Color DangerHover = Color.FromArgb(185, 28, 28);     // #B91C1C
    public static readonly Color DangerSoft = Color.FromArgb(254, 242, 242);    // #FEF2F2
}

public static class BrandAssets
{
    private static readonly Lazy<Image?> _logoPng = new(LoadLogoPng);
    private static readonly Lazy<Icon?> _appIcon = new(LoadAppIcon);

    public static Image? LogoPng => _logoPng.Value;
    public static Icon? AppIcon => _appIcon.Value;

    private static Image? LoadLogoPng()
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            using var stream = asm.GetManifestResourceStream("WebGuard.Manager.Assets.safechild-icon.png");
            if (stream == null) return null;
            using var tmp = Image.FromStream(stream);
            return new Bitmap(tmp);
        }
        catch
        {
            return null;
        }
    }

    private static Icon? LoadAppIcon()
    {
        try
        {
            return Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }
        catch
        {
            return null;
        }
    }
}

public static class WindowDwmHelper
{
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;
    private const int DwmwaCaptionColor = 35;
    private const int DwmwaTextColor = 36;
    private const int DwmwcpRound = 2;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public static void ApplyModernChrome(Form form, Color? captionColor = null, Color? textColor = null)
    {
        if (BrandAssets.AppIcon != null)
        {
            form.Icon = BrandAssets.AppIcon;
        }

        void Apply()
        {
            if (!form.IsHandleCreated) return;
            try
            {
                int round = DwmwcpRound;
                _ = DwmSetWindowAttribute(form.Handle, DwmwaWindowCornerPreference, ref round, sizeof(int));

                int cap = ToColorRef(captionColor ?? Color.White);
                _ = DwmSetWindowAttribute(form.Handle, DwmwaCaptionColor, ref cap, sizeof(int));

                int txt = ToColorRef(textColor ?? ModernTheme.TextPrimary);
                _ = DwmSetWindowAttribute(form.Handle, DwmwaTextColor, ref txt, sizeof(int));

                int brd = ToColorRef(ModernTheme.Border);
                _ = DwmSetWindowAttribute(form.Handle, DwmwaBorderColor, ref brd, sizeof(int));
            }
            catch
            {
                // Older Windows builds silently skip Win11 DWM attributes.
            }
        }

        if (form.IsHandleCreated) Apply();
        else form.HandleCreated += (_, _) => Apply();
    }

    private static int ToColorRef(Color c) => c.R | (c.G << 8) | (c.B << 16);
}

public static class GdiPathHelper
{
    public static GraphicsPath CreateRoundedRect(Rectangle bounds, int radius)
    {
        int r = Math.Max(1, Math.Min(radius, Math.Min(bounds.Width, bounds.Height) / 2));
        int d = r * 2;
        var path = new GraphicsPath();
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    public static void StyleListView(ListView lv, int rowHeight = 32)
    {
        lv.BorderStyle = BorderStyle.None;
        lv.FullRowSelect = true;
        lv.GridLines = false;
        lv.HideSelection = false;
        lv.BackColor = Color.White;
        lv.ForeColor = ModernTheme.TextPrimary;
        lv.Font = new Font("Segoe UI", 9.25F);
        if (lv.SmallImageList == null && rowHeight > 18)
        {
            var imgList = new ImageList
            {
                ImageSize = new Size(1, rowHeight),
                ColorDepth = ColorDepth.Depth32Bit
            };
            lv.SmallImageList = imgList;
        }
    }
}

public sealed class DoubleBufferedPanel : Panel
{
    public DoubleBufferedPanel()
    {
        DoubleBuffered = true;
        SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.ResizeRedraw, true);
    }
}

public sealed class RoundedCardPanel : Panel
{
    public int CornerRadius { get; set; } = 12;
    public Color CardBackColor { get; set; } = ModernTheme.CardBg;
    public Color BorderColor { get; set; } = ModernTheme.Border;
    public Color TopAccentColor { get; set; } = Color.Empty;

    public RoundedCardPanel()
    {
        DoubleBuffered = true;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        BackColor = ModernTheme.CanvasBg;
        Padding = new Padding(16);
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        Color outsideBg = Parent?.BackColor ?? ModernTheme.CanvasBg;
        e.Graphics.Clear(outsideBg);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;

        var rect = new Rectangle(0, 0, Math.Max(1, Width - 1), Math.Max(1, Height - 1));
        using var path = GdiPathHelper.CreateRoundedRect(rect, CornerRadius);
        using (var fill = new SolidBrush(CardBackColor))
        {
            g.FillPath(fill, path);
        }

        if (!TopAccentColor.IsEmpty)
        {
            g.SetClip(path);
            using var accentBrush = new SolidBrush(TopAccentColor);
            g.FillRectangle(accentBrush, 0, 0, Width, 4);
            g.ResetClip();
        }

        using var pen = new Pen(BorderColor, 1F);
        g.DrawPath(pen, path);
    }
}

public enum ModernButtonVariant
{
    Primary,
    Success,
    Warning,
    Danger,
    Secondary,
    Ghost
}

public sealed class ModernButton : Button
{
    private bool _hovered;
    private bool _pressed;

    public ModernButtonVariant Variant { get; set; } = ModernButtonVariant.Primary;
    public int CornerRadius { get; set; } = 8;

    public ModernButton()
    {
        DoubleBuffered = true;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        AutoSize = true;
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        Cursor = Cursors.Hand;
        Font = new Font("Segoe UI", 9.25F, FontStyle.Bold);
        Height = 34;
    }

    public override Size GetPreferredSize(Size proposedSize)
    {
        Size textSz = TextRenderer.MeasureText(string.IsNullOrEmpty(Text) ? " " : Text, Font);
        int w = Math.Max(MinimumSize.Width, textSz.Width + Padding.Horizontal + 22);
        int h = Math.Max(MinimumSize.Height, Math.Max(34, textSz.Height + Padding.Vertical + 12));
        return new Size(w, h);
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        base.OnMouseEnter(e);
        _hovered = true;
        Invalidate();
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        base.OnMouseLeave(e);
        _hovered = false;
        _pressed = false;
        Invalidate();
    }

    protected override void OnMouseDown(MouseEventArgs mevent)
    {
        base.OnMouseDown(mevent);
        _pressed = true;
        Invalidate();
    }

    protected override void OnMouseUp(MouseEventArgs mevent)
    {
        base.OnMouseUp(mevent);
        _pressed = false;
        Invalidate();
    }

    protected override void OnBackColorChanged(EventArgs e)
    {
        base.OnBackColorChanged(e);
        if (BackColor == ModernTheme.Primary) Variant = ModernButtonVariant.Primary;
        else if (BackColor == ModernTheme.Success) Variant = ModernButtonVariant.Success;
        else if (BackColor == ModernTheme.Warning) Variant = ModernButtonVariant.Warning;
        else if (BackColor == ModernTheme.Danger) Variant = ModernButtonVariant.Danger;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Parent?.BackColor ?? ModernTheme.CardBg);

        var (bg, hoverBg, border, fg) = GetColors();
        if (!Enabled)
        {
            bg = ModernTheme.SurfaceMuted;
            border = ModernTheme.Border;
            fg = ModernTheme.TextMuted;
        }
        else if (_pressed)
        {
            bg = ControlPaint.Dark(hoverBg, 0.08F);
        }
        else if (_hovered)
        {
            bg = hoverBg;
        }

        var rect = new Rectangle(1, 1, Math.Max(1, Width - 3), Math.Max(1, Height - 3));
        using var path = GdiPathHelper.CreateRoundedRect(rect, CornerRadius);
        using (var brush = new SolidBrush(bg))
        {
            g.FillPath(brush, path);
        }

        if (border != Color.Empty)
        {
            using var pen = new Pen(border, 1F);
            g.DrawPath(pen, path);
        }

        TextRenderer.DrawText(g, Text, Font, rect, fg,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
    }

    private (Color Bg, Color HoverBg, Color Border, Color Fg) GetColors()
    {
        return Variant switch
        {
            ModernButtonVariant.Primary => (ModernTheme.Primary, ModernTheme.PrimaryHover, Color.Empty, Color.White),
            ModernButtonVariant.Success => (ModernTheme.Success, ModernTheme.SuccessDark, Color.Empty, Color.White),
            ModernButtonVariant.Warning => (ModernTheme.Warning, Color.FromArgb(180, 83, 9), Color.Empty, Color.White),
            ModernButtonVariant.Danger => (ModernTheme.Danger, ModernTheme.DangerHover, Color.Empty, Color.White),
            ModernButtonVariant.Secondary => (ModernTheme.SurfaceMuted, Color.FromArgb(226, 232, 240), ModernTheme.Border, ModernTheme.TextPrimary),
            ModernButtonVariant.Ghost => (Color.White, ModernTheme.SurfaceMuted, ModernTheme.Border, ModernTheme.TextPrimary),
            _ => (ModernTheme.Primary, ModernTheme.PrimaryHover, Color.Empty, Color.White)
        };
    }
}

public sealed class PillToggleSwitch : CheckBox
{
    public PillToggleSwitch()
    {
        DoubleBuffered = true;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        AutoSize = false;
        Height = 28;
        Cursor = Cursors.Hand;
        Font = new Font("Segoe UI", 9.5F, FontStyle.Regular);
        ForeColor = ModernTheme.TextPrimary;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Parent?.BackColor ?? ModernTheme.CardBg);

        const int trackW = 42;
        const int trackH = 22;
        int trackY = (Height - trackH) / 2;
        var trackRect = new Rectangle(1, trackY, trackW, trackH);

        Color trackColor = !Enabled
            ? Color.FromArgb(203, 213, 225)
            : Checked ? ModernTheme.Success : Color.FromArgb(203, 213, 225);

        using (var path = GdiPathHelper.CreateRoundedRect(trackRect, trackH / 2))
        using (var brush = new SolidBrush(trackColor))
        {
            g.FillPath(brush, path);
        }

        const int thumbSize = 16;
        int thumbX = Checked ? trackW - thumbSize - 2 : 4;
        int thumbY = trackY + (trackH - thumbSize) / 2;
        using (var thumbBrush = new SolidBrush(Color.White))
        {
            g.FillEllipse(thumbBrush, thumbX, thumbY, thumbSize, thumbSize);
        }

        if (!string.IsNullOrEmpty(Text))
        {
            var textRect = new Rectangle(trackW + 10, 0, Math.Max(10, Width - trackW - 12), Height);
            Color fg = Enabled ? ForeColor : ModernTheme.TextMuted;
            TextRenderer.DrawText(g, Text, Font, textRect, fg,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }
    }
}

public sealed class DoubleBufferedTableLayoutPanel : TableLayoutPanel
{
    public DoubleBufferedTableLayoutPanel()
    {
        DoubleBuffered = true;
        SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
    }
}

public sealed class DoubleBufferedListView : ListView
{
    public DoubleBufferedListView()
    {
        DoubleBuffered = true;
    }
}

/// <summary>
/// Custom GDI+ painted navigation button for the left sidebar rail with vector icons.
/// </summary>
public sealed class SidebarNavButton : Control
{
    private bool _selected;
    private bool _hovered;

    public string IconGlyph { get; set; } = "•";
    public int PageIndex { get; set; }

    public bool Selected
    {
        get => _selected;
        set
        {
            if (_selected == value) return;
            _selected = value;
            Invalidate();
        }
    }

    public SidebarNavButton()
    {
        DoubleBuffered = true;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        Height = 42;
        Width = 216;
        Cursor = Cursors.Hand;
        Font = new Font("Segoe UI", 9.5F, FontStyle.Regular);
        Margin = new Padding(6, 2, 6, 2);
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        base.OnMouseEnter(e);
        _hovered = true;
        Invalidate();
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        base.OnMouseLeave(e);
        _hovered = false;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(ModernTheme.SidebarBg);

        var rect = new Rectangle(2, 1, Width - 4, Height - 2);
        if (_selected || _hovered)
        {
            using var bgBrush = new SolidBrush(_selected ? ModernTheme.SidebarActive : ModernTheme.SidebarHover);
            using var path = GdiPathHelper.CreateRoundedRect(rect, 8);
            g.FillPath(bgBrush, path);
        }

        if (_selected)
        {
            using var accentBrush = new SolidBrush(ModernTheme.SidebarAccent);
            using var pill = GdiPathHelper.CreateRoundedRect(new Rectangle(4, 9, 4, Height - 18), 2);
            g.FillPath(accentBrush, pill);
        }

        Color fg = _selected ? ModernTheme.SidebarTextActive : ModernTheme.SidebarText;
        Color iconColor = _selected ? ModernTheme.SidebarAccent : fg;
        DrawNavVectorIcon(g, PageIndex, new Rectangle(18, (Height - 16) / 2, 16, 16), iconColor);

        using var labelFont = new Font("Segoe UI", 9.5F, _selected ? FontStyle.Bold : FontStyle.Regular);
        var textRect = new Rectangle(46, 0, Width - 52, Height);
        TextRenderer.DrawText(g, Text, labelFont, textRect, fg,
            TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
    }

    private static void DrawNavVectorIcon(Graphics g, int pageIndex, Rectangle r, Color color)
    {
        using var pen = new Pen(color, 1.6F)
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round,
            LineJoin = LineJoin.Round
        };
        using var brush = new SolidBrush(color);

        int x = r.X;
        int y = r.Y;
        switch (pageIndex)
        {
            case 0: // Overview: 2x2 dashboard tiles
                g.DrawRectangle(pen, x + 1, y + 1, 6, 6);
                g.DrawRectangle(pen, x + 9, y + 1, 6, 6);
                g.DrawRectangle(pen, x + 1, y + 9, 6, 6);
                g.DrawRectangle(pen, x + 9, y + 9, 6, 6);
                break;

            case 1: // Users & Profiles
                g.DrawEllipse(pen, x + 4, y + 1, 6, 6);
                g.DrawArc(pen, x + 1, y + 9, 12, 8, 180, 180);
                g.DrawLine(pen, x + 13, y + 5, x + 15, y + 5);
                g.DrawLine(pen, x + 14, y + 4, x + 14, y + 6);
                break;

            case 2: // Website & Anti-VPN: Globe
                g.DrawEllipse(pen, x + 1, y + 1, 14, 14);
                g.DrawEllipse(pen, x + 5, y + 1, 6, 14);
                g.DrawLine(pen, x + 1, y + 8, x + 15, y + 8);
                break;

            case 3: // Apps (.exe): Window
                g.DrawRectangle(pen, x + 1, y + 2, 14, 12);
                g.DrawLine(pen, x + 1, y + 6, x + 15, y + 6);
                g.FillEllipse(brush, x + 3, y + 3, 2, 2);
                g.FillEllipse(brush, x + 6, y + 3, 2, 2);
                break;

            case 4: // Schedule: Clock
                g.DrawEllipse(pen, x + 1, y + 1, 14, 14);
                g.DrawLine(pen, x + 8, y + 4, x + 8, y + 8);
                g.DrawLine(pen, x + 8, y + 8, x + 11, y + 10);
                break;

            case 5: // Reports & Logs: Bar chart
                g.DrawLine(pen, x + 1, y + 14, x + 15, y + 14);
                g.FillRectangle(brush, x + 3, y + 8, 2.5F, 6);
                g.FillRectangle(brush, x + 7, y + 4, 2.5F, 10);
                g.FillRectangle(brush, x + 11, y + 6, 2.5F, 8);
                break;

            case 6: // System & Protection: Shield
                var pts = new[]
                {
                    new Point(x + 8, y + 1),
                    new Point(x + 14, y + 3),
                    new Point(x + 14, y + 8),
                    new Point(x + 8, y + 15),
                    new Point(x + 2, y + 8),
                    new Point(x + 2, y + 3)
                };
                g.DrawPolygon(pen, pts);
                g.DrawLines(pen, new[] { new Point(x + 5, y + 8), new Point(x + 7, y + 10), new Point(x + 11, y + 6) });
                break;

            default: // Help & Donate: Heart
                var h = new GraphicsPath();
                h.AddArc(x + 1, y + 2, 7, 7, 150, 200);
                h.AddArc(x + 8, y + 2, 7, 7, 190, 200);
                h.AddLine(x + 15, y + 7, x + 8, y + 14);
                h.AddLine(x + 8, y + 14, x + 1, y + 7);
                h.CloseFigure();
                g.DrawPath(pen, h);
                h.Dispose();
                break;
        }
    }
}

public static class AgePresetHelper
{
    public const string Elementary = "Elementary";
    public const string MiddleSchool = "MiddleSchool";
    public const string HighSchool = "HighSchool";
    public const string Custom = "Custom";

    public sealed record PresetOption(string Key, string Label)
    {
        public override string ToString() => Label;
    }

    public static IReadOnlyList<PresetOption> Options { get; } = new[]
    {
        new PresetOption(Elementary, "Tiểu học (Nghiêm ngặt: 60-90p/ngày, chặn MXH/Game)"),
        new PresetOption(MiddleSchool, "THCS (Cân bằng: 120-180p/ngày, chặn MXH/VPN/DoH)"),
        new PresetOption(HighSchool, "THPT (Linh hoạt: 180-240p/ngày, chống VPN/DoH)"),
        new PresetOption(Custom, "Tùy chỉnh thủ công")
    };

    public static string GetDisplayLabel(string? key)
    {
        return Options.FirstOrDefault(o => o.Key.Equals(key, StringComparison.OrdinalIgnoreCase))?.Label
               ?? "Tùy chỉnh thủ công";
    }

    public static void ApplyPreset(ChildProfile profile, string presetKey)
    {
        profile.AgePreset = presetKey;
        if (presetKey.Equals(Custom, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        profile.Schedule ??= new ProfileSchedule();
        profile.Schedule.Weekly = ProfileSchedule.CreateDefaultWeekly();
        profile.Schedule.Enabled = true;

        if (presetKey.Equals(Elementary, StringComparison.OrdinalIgnoreCase))
        {
            profile.BlockNewInstallers = true;
            profile.CategoryPresets = new List<string>
            {
                DomainCategoryPresets.AntiDoH,
                DomainCategoryPresets.AntiVpn,
                DomainCategoryPresets.Social,
                DomainCategoryPresets.Video,
                DomainCategoryPresets.Gaming
            };
            SetWeekly(profile.Schedule.Weekly, 60, "07:30-20:30", 90, "08:00-21:00");
        }
        else if (presetKey.Equals(MiddleSchool, StringComparison.OrdinalIgnoreCase))
        {
            profile.BlockNewInstallers = true;
            profile.CategoryPresets = new List<string>
            {
                DomainCategoryPresets.AntiDoH,
                DomainCategoryPresets.AntiVpn,
                DomainCategoryPresets.Social
            };
            SetWeekly(profile.Schedule.Weekly, 120, "07:00-21:30", 180, "07:30-22:00");
        }
        else if (presetKey.Equals(HighSchool, StringComparison.OrdinalIgnoreCase))
        {
            profile.BlockNewInstallers = false;
            profile.CategoryPresets = new List<string>
            {
                DomainCategoryPresets.AntiDoH,
                DomainCategoryPresets.AntiVpn
            };
            SetWeekly(profile.Schedule.Weekly, 180, "06:30-22:30", 240, "07:00-23:00");
        }
    }

    private static void SetWeekly(List<DayScheduleRule> weekly, int weekdayMin, string weekdayWin, int weekendMin, string weekendWin)
    {
        foreach (var d in weekly)
        {
            bool isWeekend = d.Day is DayOfWeek.Saturday or DayOfWeek.Sunday;
            d.DailyMaxMinutes = isWeekend ? weekendMin : weekdayMin;
            d.AllowedWindows = new List<string> { isWeekend ? weekendWin : weekdayWin };
        }
    }
}

