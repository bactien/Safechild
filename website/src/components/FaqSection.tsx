import { useState } from 'react';
import { ChevronDown } from 'lucide-react';

const faqs = [
  {
    q: 'Safechild có làm chậm máy hay ảnh hưởng tài khoản làm việc của cha mẹ không?',
    a: 'Không. Nhờ cơ chế lọc theo User SID (WFP ALE_USER_ID) và Anti-Lockout, tài khoản Admin của cha mẹ không đi qua bộ lọc hạn chế — giữ nguyên tốc độ mạng gốc 100%.',
  },
  {
    q: 'Nếu con cài trình duyệt khác, bật VPN hoặc bật DNS-over-HTTPS trong Chrome/Edge thì sao?',
    a: 'Safechild áp dụng chặn theo User SID ở tầng nhân Windows (WFP), cắt kết nối HTTP/3 QUIC (UDP 443), các cổng VPN thông dụng (OpenVPN/WireGuard/IKEv2) và danh sách domain DoH của Google/Cloudflare/NextDNS, đồng thời chặn chạy file cài đặt (.msi / setup) từ Downloads/Temp trên Standard User.',
  },
  {
    q: 'Tôi quên mật khẩu quản trị Safechild Manager thì phải làm sao?',
    a: 'Bạn cần đăng nhập bằng tài khoản Windows Admin (UAC), mở PowerShell bằng quyền Administrator và chạy lệnh: "C:\\Program Files\\WebGuard\\WebGuard.exe" password clear. Tài khoản Standard User của con không có quyền này nên không thể tự xóa mật khẩu.',
  },
  {
    q: 'Cách gỡ cài đặt Safechild hoàn toàn và khôi phục mạng mặc định?',
    a: 'Mở Settings → Apps → Installed apps → tìm "Safechild" và nhấn Uninstall (hoặc chạy WebGuard.exe uninstall). Chương trình tự động gỡ Windows Service, xóa quy tắc WFP, khôi phục proxy WinINET và mở khóa toàn bộ ổ đĩa an toàn.',
  },
];

export function FaqSection() {
  const [openIndex, setOpenIndex] = useState<number | null>(0);

  return (
    <section id="faq" className="bg-slate-50 py-20">
      <div className="mx-auto max-w-3xl px-4 sm:px-6 lg:px-8">
        <div className="text-center">
          <span className="text-xs font-bold uppercase tracking-wider text-blue-600">Giải đáp nhanh</span>
          <h2 className="mt-2 text-3xl font-extrabold tracking-tight text-slate-900">Câu hỏi thường gặp</h2>
        </div>

        <div className="mt-10 space-y-3">
          {faqs.map((item, idx) => {
            const isOpen = openIndex === idx;
            return (
              <div key={item.q} className="overflow-hidden rounded-2xl border border-slate-200 bg-white">
                <button
                  type="button"
                  onClick={() => setOpenIndex(isOpen ? null : idx)}
                  className="flex w-full items-center justify-between px-6 py-4 text-left font-bold text-slate-900 hover:bg-slate-50"
                >
                  <span className="pr-4 text-sm sm:text-base">{item.q}</span>
                  <ChevronDown
                    className={`h-5 w-5 shrink-0 text-slate-400 transition-transform duration-200 ${
                      isOpen ? 'rotate-180 text-blue-600' : ''
                    }`}
                  />
                </button>
                {isOpen && (
                  <div className="border-t border-slate-100 px-6 py-4 text-sm leading-relaxed text-slate-600">
                    {item.a}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

