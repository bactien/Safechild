import { useState } from 'react';
import { Copy, Check, Heart, MessageCircle, ExternalLink } from 'lucide-react';
import { RELEASE_INFO } from '../data/releaseInfo';

export function SupportDonateSection() {
  const [copiedAcc, setCopiedAcc] = useState(false);

  const copyAccount = () => {
    navigator.clipboard.writeText(RELEASE_INFO.bankAccount);
    setCopiedAcc(true);
    setTimeout(() => setCopiedAcc(false), 2000);
  };

  return (
    <section id="ho-tro" className="bg-white py-20">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-2xl text-center">
          <span className="text-xs font-bold uppercase tracking-wider text-blue-600">Đồng hành cùng tác giả</span>
          <h2 className="mt-2 text-3xl font-extrabold tracking-tight text-slate-900">
            Hỗ trợ kỹ thuật qua Zalo & Ủng hộ phát triển
          </h2>
          <p className="mt-3 text-sm text-slate-600">
            Safechild hoàn toàn miễn phí cho phụ huynh Việt Nam. Mọi đóng góp và phản hồi giúp dự án ngày càng hoàn thiện hơn.
          </p>
        </div>

        <div className="mt-12 grid gap-8 lg:grid-cols-12">
          {/* Zalo Support Card */}
          <div className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-slate-50/70 p-8 lg:col-span-5">
            <div>
              <div className="inline-flex h-12 w-12 items-center justify-center rounded-xl bg-blue-600 text-white">
                <MessageCircle className="h-6 w-6" />
              </div>
              <h3 className="mt-5 text-xl font-bold text-slate-900">Hỗ trợ cài đặt & Xử lý lỗi</h3>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-600">
                Cần hỗ trợ thiết lập User cho con, xử lý xung đột phần mềm hoặc góp ý tính năng mới? Nhắn tin trực tiếp qua Zalo kỹ thuật:
              </p>

              <div className="mt-6 rounded-xl border border-slate-200 bg-white p-4">
                <div className="text-xs font-semibold uppercase text-slate-500">Số Zalo hỗ trợ</div>
                <div className="mt-1 font-mono text-2xl font-extrabold text-blue-600">{RELEASE_INFO.zaloPhone}</div>
              </div>
            </div>

            <a
              href={RELEASE_INFO.zaloUrl}
              target="_blank"
              rel="noreferrer"
              className="mt-6 inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 px-5 py-3 text-sm font-bold text-white transition-colors hover:bg-blue-700"
            >
              Mở Zalo Chat ngay
              <ExternalLink className="h-4 w-4" />
            </a>
          </div>

          {/* Donate VietQR Card */}
          <div className="rounded-2xl border border-slate-200 bg-white p-8 shadow-sm lg:col-span-7">
            <div className="grid items-center gap-6 sm:grid-cols-12">
              <div className="sm:col-span-7">
                <div className="inline-flex items-center gap-2 rounded-full bg-rose-50 px-3 py-1 text-xs font-bold text-rose-700">
                  <Heart className="h-3.5 w-3.5 fill-rose-600 text-rose-600" /> Mời tác giả ly cà phê
                </div>
                <h3 className="mt-4 text-xl font-bold text-slate-900">Ủng hộ phát triển Safechild</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-600">
                  Quét mã VietQR bên cạnh bằng ứng dụng ngân hàng hoặc chuyển khoản trực tiếp để tiếp sức cho tác giả duy trì và nâng cấp miễn phí:
                </p>

                <dl className="mt-5 space-y-2.5 rounded-xl bg-slate-50 p-4 text-sm">
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Ngân hàng</dt>
                    <dd className="font-semibold text-slate-900">{RELEASE_INFO.bankName}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Chủ tài khoản</dt>
                    <dd className="font-bold text-slate-900">{RELEASE_INFO.bankOwner}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-slate-500">Số tài khoản</dt>
                    <dd className="flex items-center gap-2 font-mono font-bold text-blue-700">
                      {RELEASE_INFO.bankAccount}
                      <button
                        type="button"
                        onClick={copyAccount}
                        className="inline-flex items-center gap-1 rounded bg-white px-2 py-0.5 text-xs font-sans font-semibold text-slate-700 ring-1 ring-slate-200 hover:bg-slate-100"
                      >
                        {copiedAcc ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                        {copiedAcc ? 'Đã chép' : 'Copy'}
                      </button>
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="flex flex-col items-center sm:col-span-5">
                <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white p-2 shadow-sm">
                  <img
                    src="/donate-qr.jpg"
                    alt="Mã VietQR ủng hộ tác giả LE XUAN TIEN - MB Bank"
                    className="h-auto w-56 rounded-xl object-contain"
                  />
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

