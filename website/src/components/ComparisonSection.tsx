import { Check, Minus } from 'lucide-react';

const rows = [
  {
    feature: 'Chặn theo từng Windows User (SID)',
    safechild: 'Có — WFP ALE_USER_ID + Proxy theo SID',
    hosts: 'Không — Áp dụng chung toàn máy',
  },
  {
    feature: 'Chặn trình duyệt đổi DNS-over-HTTPS / VPN / QUIC',
    safechild: 'Có — Cắt UDP 443 & cổng VPN tầng Kernel',
    hosts: 'Không — Dễ qua mặt bằng DoH/VPN',
  },
  {
    feature: 'Kiểm soát ứng dụng .exe & đếm giờ dùng thực tế',
    safechild: 'Có — Chống đổi tên shortcut + cảnh báo',
    hosts: 'Không',
  },
  {
    feature: 'Chặn trẻ cài phần mềm mới (.msi / setup)',
    safechild: 'Có — Kèm mở khóa tạm thời 15 phút',
    hosts: 'Không',
  },
  {
    feature: 'Bảo vệ Anti-Lockout cho Admin & Offline 100%',
    safechild: 'Có — Không gửi dữ liệu ra máy chủ ngoài',
    hosts: 'Thủ công — Dễ tự khóa nhầm mình',
  },
];

export function ComparisonSection() {
  return (
    <section id="so-sanh" className="bg-slate-50 py-20">
      <div className="mx-auto max-w-5xl px-4 sm:px-6 lg:px-8">
        <div className="text-center">
          <span className="text-xs font-bold uppercase tracking-wider text-blue-600">Tại sao chọn Safechild?</span>
          <h2 className="mt-2 text-3xl font-extrabold tracking-tight text-slate-900">
            So sánh với cách sửa file Hosts hay chặn DNS truyền thống
          </h2>
        </div>

        <div className="mt-10 overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-900 text-white">
                  <th className="px-6 py-4 font-bold">Tiêu chí bảo vệ</th>
                  <th className="px-6 py-4 font-bold text-emerald-400">Safechild (WebGuard)</th>
                  <th className="px-6 py-4 font-semibold text-slate-300">Sửa Hosts / DNS Router</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {rows.map((r) => (
                  <tr key={r.feature} className="hover:bg-slate-50/70">
                    <td className="px-6 py-4 font-semibold text-slate-900">{r.feature}</td>
                    <td className="px-6 py-4 text-emerald-700">
                      <span className="inline-flex items-center gap-2 font-medium">
                        <Check className="h-4 w-4 shrink-0 text-emerald-600" />
                        {r.safechild}
                      </span>
                    </td>
                    <td className="px-6 py-4 text-slate-500">
                      <span className="inline-flex items-center gap-2">
                        <Minus className="h-4 w-4 shrink-0 text-slate-400" />
                        {r.hosts}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}

