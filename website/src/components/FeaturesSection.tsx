import {
  ShieldAlert,
  UserCheck,
  AppWindow,
  CalendarClock,
  HardDrive,
  LockKeyhole,
} from 'lucide-react';

const features = [
  {
    icon: UserCheck,
    title: 'Quản lý theo từng User Windows (SID)',
    desc: 'Phân tách quy tắc chuẩn xác cho từng tài khoản Standard User của con (Tiểu học / THCS / THPT). Cha mẹ dùng tài khoản Admin vẫn lướt web & làm việc không giới hạn.',
    color: 'text-blue-600 bg-blue-50',
  },
  {
    icon: ShieldAlert,
    title: 'Chặn Web & Chống vượt rào WFP + SNI',
    desc: 'Ngăn HTTPS theo SNI + chặn cứng DNS-over-HTTPS (DoH), HTTP/3 QUIC (UDP 443), các cổng VPN phổ biến (1194, 51820, 500, 4500) ở tầng nhân Windows Filtering Platform.',
    color: 'text-emerald-600 bg-emerald-50',
  },
  {
    icon: AppWindow,
    title: 'Kiểm soát ứng dụng .exe & Chặn bộ cài',
    desc: 'Nhận diện chính xác tệp thực thi .exe gốc (chống đổi tên shortcut), đếm phút sử dụng thực tế, cảnh báo đếm ngược trên màn hình và tự chặn bộ cài mới (.msi / setup) trong 15 phút mở khóa.',
    color: 'text-indigo-600 bg-indigo-50',
  },
  {
    icon: CalendarClock,
    title: 'Lập lịch học tập & Kỳ nghỉ thông minh',
    desc: 'Thiết lập khung giờ được phép dùng máy và tổng hạn mức phút cho từng ngày Thứ 2–Chủ Nhật, cộng thêm lịch ưu tiên riêng cho kỳ thi / nghỉ hè / cuối tuần.',
    color: 'text-amber-600 bg-amber-50',
  },
  {
    icon: HardDrive,
    title: 'Khóa ổ đĩa dữ liệu nhạy cảm theo User',
    desc: 'Ẩn và chặn truy cập phân vùng D:, E: chứa tài liệu công việc đối với tài khoản của con qua NTFS ACL & Explorer Policy — kèm nút mở khóa khẩn cấp 1 chạm.',
    color: 'text-rose-600 bg-rose-50',
  },
  {
    icon: LockKeyhole,
    title: 'Bảo vệ 2 lớp & Anti-Lockout an toàn',
    desc: 'Mật khẩu riêng (PBKDF2-SHA256) ngoài UAC Windows, khóa sau 5 lần nhập sai, chạy dạng SYSTEM Service khó tắt trái phép nhưng luôn giữ quyền khôi phục cho tài khoản Admin chính.',
    color: 'text-slate-700 bg-slate-100',
  },
];

export function FeaturesSection() {
  return (
    <section id="tinh-nang" className="bg-white py-20 sm:py-24">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-2xl text-center">
          <span className="text-xs font-bold uppercase tracking-wider text-blue-600">Kiến trúc bảo vệ đa tầng</span>
          <h2 className="mt-2 text-3xl font-extrabold tracking-tight text-slate-900 sm:text-4xl">
            Đầy đủ công cụ bảo vệ chuẩn doanh nghiệp cho gia đình
          </h2>
          <p className="mt-4 text-base text-slate-600">
            Không cần cài phần mềm gián điệp hay thu thập dữ liệu đám mây — mọi quy tắc chạy cục bộ ngay trên Windows của bạn.
          </p>
        </div>

        <div className="mt-14 grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
          {features.map((f) => {
            const Icon = f.icon;
            return (
              <div
                key={f.title}
                className="group rounded-2xl border border-slate-200 bg-white p-7 transition-all duration-200 hover:-translate-y-1 hover:border-blue-200 hover:shadow-xl hover:shadow-slate-200/60"
              >
                <div className={`inline-flex h-12 w-12 items-center justify-center rounded-xl ${f.color}`}>
                  <Icon className="h-6 w-6" />
                </div>
                <h3 className="mt-5 text-lg font-bold text-slate-900">{f.title}</h3>
                <p className="mt-2.5 text-sm leading-relaxed text-slate-600">{f.desc}</p>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

