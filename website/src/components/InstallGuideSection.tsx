import { AlertTriangle, Download, ShieldCheck, UserPlus, Sliders, Terminal } from 'lucide-react';
import { RELEASE_INFO } from '../data/releaseInfo';

const steps = [
  {
    num: '01',
    icon: Download,
    title: 'Tải bộ cài đặt Safechild Setup (.exe)',
    desc: `Tải tệp ${RELEASE_INFO.installerName} (${RELEASE_INFO.installerSizeMb}). Bộ cài đã đóng gói sẵn .NET Runtime, chạy độc lập không cần mạng.`,
  },
  {
    num: '02',
    icon: ShieldCheck,
    title: 'Vượt qua cảnh báo Windows SmartScreen (nếu hiện)',
    desc: 'Vì đây là phần mềm mã nguồn mở cộng đồng chưa ký chứng thư thương mại EV, hãy bấm "More info" (Thông tin khác) → chọn "Run anyway" (Vẫn chạy), sau đó xác nhận hộp thoại UAC (Yes).',
  },
  {
    num: '03',
    icon: UserPlus,
    title: 'Tạo mật khẩu quản trị & Tài khoản cho con',
    desc: 'Trong lần mở đầu tiên, đặt mật khẩu quản trị Safechild. Vào mục "Người dùng & Hồ sơ" → bấm "+ Tạo Standard User" để tạo tài khoản riêng cho con với mẫu Tiểu học / THCS / THPT.',
  },
  {
    num: '04',
    icon: Sliders,
    title: 'Tùy chỉnh Website, Ứng dụng & Lịch học',
    desc: 'Bật sẵn các bộ lọc Anti-DoH, Anti-VPN, Mạng xã hội, giới hạn game (.exe), khung giờ dùng máy và khóa ổ đĩa chứa dữ liệu công việc. Nhấn Lưu để áp dụng tức thì.',
  },
];

export function InstallGuideSection() {
  return (
    <section id="huong-dan" className="bg-white py-20 sm:py-24">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-2xl text-center">
          <span className="text-xs font-bold uppercase tracking-wider text-blue-600">Cài đặt trong 3 phút</span>
          <h2 className="mt-2 text-3xl font-extrabold tracking-tight text-slate-900 sm:text-4xl">
            Hướng dẫn tải & thiết lập chuẩn cho phụ huynh
          </h2>
        </div>

        <div className="mt-14 grid gap-6 md:grid-cols-2 lg:grid-cols-4">
          {steps.map((s) => {
            const Icon = s.icon;
            return (
              <div key={s.num} className="relative rounded-2xl border border-slate-200 bg-slate-50/70 p-6">
                <div className="flex items-center justify-between">
                  <span className="inline-flex h-11 w-11 items-center justify-center rounded-xl bg-blue-600 text-white shadow-sm">
                    <Icon className="h-5 w-5" />
                  </span>
                  <span className="font-mono text-2xl font-extrabold text-slate-300">{s.num}</span>
                </div>
                <h3 className="mt-5 text-base font-bold text-slate-900">{s.title}</h3>
                <p className="mt-2.5 text-sm leading-relaxed text-slate-600">{s.desc}</p>
                {s.num === '01' && (
                  <a
                    href={RELEASE_INFO.releasePageUrl}
                    className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-bold text-white hover:bg-blue-700"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Tải {RELEASE_INFO.installerName}
                  </a>
                )}
              </div>
            );
          })}
        </div>

        {/* SmartScreen + Admin CLI Callouts */}
        <div className="mt-10 grid gap-6 lg:grid-cols-2">
          <div className="rounded-2xl border border-amber-200 bg-amber-50/70 p-6">
            <div className="flex items-start gap-3">
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
              <div>
                <h4 className="text-sm font-bold text-amber-950">Lưu ý quan trọng khi cài & sử dụng hằng ngày</h4>
                <ul className="mt-2 list-disc space-y-1.5 pl-4 text-sm text-amber-900/90">
                  <li>Luôn đặt mật khẩu cho tài khoản <strong>Admin của cha mẹ</strong> và giao tài khoản <strong>Standard User</strong> cho con sử dụng.</li>
                  <li>Nếu Windows Defender SmartScreen hiện màn hình xanh "Windows protected your PC", chọn <strong>More info → Run anyway</strong>.</li>
                  <li>Muốn cài phần mềm mới cho con học, dùng nút <strong>Mở khóa bộ cài tạm thời (15 phút)</strong> ngay trên màn hình Tổng quan.</li>
                </ul>
              </div>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-navy-950 p-6 text-slate-200">
            <div className="flex items-center gap-2 text-sm font-bold text-white">
              <Terminal className="h-4 w-4 text-emerald-400" />
              Cài đặt từ mã nguồn / Dành cho kỹ thuật viên (PowerShell Admin)
            </div>
            <pre className="mt-3 overflow-x-auto rounded-xl bg-slate-900/90 p-3.5 font-mono text-xs leading-relaxed text-slate-300">
{`git clone https://github.com/bactien/Safechild.git
cd Safechild
.\\scripts\\build.ps1
.\\scripts\\install.ps1
"C:\\Program Files\\WebGuard\\WebGuard.exe" selftest`}
            </pre>
            <p className="mt-2.5 text-xs text-slate-400">
              Kiểm tra SHA-256 trước khi chạy: <code className="text-emerald-400">Get-FileHash {RELEASE_INFO.installerName} -Algorithm SHA256</code>
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}

