import { useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Check,
  Download,
  Lock,
  Shield,
  Users,
  Globe,
  Clock,
  AppWindow,
  BarChart3,
} from 'lucide-react';
import { RELEASE_INFO } from '../data/releaseInfo';

type MockTab = 'overview' | 'users' | 'domains' | 'apps';

export function HeroSection() {
  const [activeTab, setActiveTab] = useState<MockTab>('overview');
  const [copiedSha, setCopiedSha] = useState(false);

  const handleCopySha = () => {
    navigator.clipboard.writeText(RELEASE_INFO.sha256);
    setCopiedSha(true);
    setTimeout(() => setCopiedSha(false), 2000);
  };

  return (
    <section id="tai-xuong" className="relative overflow-hidden bg-navy-950 pb-20 pt-14 text-white sm:pt-20 lg:pb-28">
      {/* Subtle radial glow backdrop */}
      <div className="pointer-events-none absolute -left-32 top-0 h-96 w-96 rounded-full bg-blue-600/20 blur-3xl" />
      <div className="pointer-events-none absolute -right-32 bottom-0 h-96 w-96 rounded-full bg-emerald-500/15 blur-3xl" />

      <div className="relative mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="grid items-center gap-12 lg:grid-cols-12">
          {/* Left Hero Copy */}
          <div className="lg:col-span-6">
            <div className="inline-flex items-center gap-2 rounded-full border border-blue-400/30 bg-blue-500/10 px-3.5 py-1.5 text-xs font-semibold text-blue-300">
              <Shield className="h-3.5 w-3.5 text-emerald-400" />
              Kiểm soát cấp nhân Windows Filtering Platform (WFP)
            </div>

            <h1 className="mt-5 text-3xl font-extrabold leading-tight tracking-tight text-white sm:text-5xl">
              Bảo vệ con trẻ an toàn trên Windows —{' '}
              <span className="bg-gradient-to-r from-blue-400 to-emerald-400 bg-clip-text text-transparent">
                tách biệt hoàn toàn tài khoản cha mẹ
              </span>
            </h1>

            <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
              Chặn website, ngăn vượt rào VPN/DoH, giới hạn ứng dụng <code className="font-mono text-blue-300">.exe</code>,
              đếm giờ dùng máy thực tế và khóa ổ đĩa nhạy cảm theo từng Windows User SID — cha mẹ vẫn làm việc bình
              thường với cơ chế Anti-Lockout.
            </p>

            {/* Trust pills */}
            <div className="mt-6 grid grid-cols-2 gap-3 text-sm text-slate-300 sm:flex sm:flex-wrap sm:gap-5">
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" /> Miễn phí & Offline hoàn toàn
              </span>
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" /> Tự chạy Service nền
              </span>
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" /> Bảo vệ bằng Mật khẩu + UAC
              </span>
            </div>

            {/* Download CTA card */}
            <div className="mt-8 flex flex-col gap-3 sm:flex-row sm:items-center">
              <a
                href={RELEASE_INFO.releasePageUrl}
                className="inline-flex items-center justify-center gap-2.5 rounded-xl bg-blue-600 px-6 py-3.5 text-base font-bold text-white shadow-lg shadow-blue-600/30 transition-all hover:-translate-y-0.5 hover:bg-blue-500"
              >
                <Download className="h-5 w-5" />
                Tải Safechild Setup v{RELEASE_INFO.version}
              </a>
              <a
                href="#tinh-nang"
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-slate-700 bg-slate-900/70 px-5 py-3.5 text-sm font-semibold text-slate-200 transition-colors hover:border-slate-500 hover:bg-slate-800"
              >
                Xem kiến trúc & Tính năng
              </a>
            </div>

            {/* Spec & SHA-256 verification pill */}
            <div className="mt-5 rounded-xl border border-slate-800 bg-slate-900/80 p-3.5 text-xs text-slate-400">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  <strong className="text-slate-200">{RELEASE_INFO.installerName}</strong> • {RELEASE_INFO.osSupport} •{' '}
                  {RELEASE_INFO.installerSizeMb}
                </span>
                <button
                  type="button"
                  onClick={handleCopySha}
                  className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-2 py-1 font-mono text-[11px] text-slate-300 hover:bg-slate-700"
                >
                  {copiedSha ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                  {copiedSha ? 'Đã chép SHA-256' : 'Copy SHA-256'}
                </button>
              </div>
              <div className="mt-1.5 truncate font-mono text-[11px] text-slate-500">
                SHA-256: <span className="text-slate-300">{RELEASE_INFO.sha256}</span>
              </div>
            </div>
          </div>

          {/* Right Interactive Desktop Mockup */}
          <div className="lg:col-span-6">
            <div className="overflow-hidden rounded-2xl border border-slate-700/70 bg-slate-50 text-slate-900 shadow-2xl shadow-black/50">
              {/* Simulated Windows Titlebar */}
              <div className="flex items-center justify-between border-b border-slate-200 bg-white px-4 py-2.5">
                <div className="flex items-center gap-2">
                  <img src="/safechild-logo.svg" alt="" className="h-4 w-4" />
                  <span className="text-xs font-semibold text-slate-700">Safechild Manager — Demo giao diện</span>
                </div>
                <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700">
                  Service: Đang chạy
                </span>
              </div>

              <div className="grid min-h-[340px] grid-cols-12">
                {/* Dark Sidebar inside Mockup */}
                <div className="col-span-4 flex flex-col justify-between bg-navy-950 p-3 text-slate-300">
                  <div className="space-y-1">
                    {[
                      { id: 'overview', label: 'Tổng quan', icon: BarChart3 },
                      { id: 'users', label: 'Người dùng', icon: Users },
                      { id: 'domains', label: 'Website & VPN', icon: Globe },
                      { id: 'apps', label: 'Ứng dụng .exe', icon: AppWindow },
                    ].map((tab) => {
                      const Icon = tab.icon;
                      const active = activeTab === tab.id;
                      return (
                        <button
                          key={tab.id}
                          type="button"
                          onClick={() => setActiveTab(tab.id as MockTab)}
                          className={`flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs font-medium transition-colors ${
                            active
                              ? 'border-l-2 border-blue-500 bg-slate-800 text-white'
                              : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                          }`}
                        >
                          <Icon className={`h-3.5 w-3.5 ${active ? 'text-blue-400' : ''}`} />
                          {tab.label}
                        </button>
                      );
                    })}
                  </div>
                  <div className="mt-4 rounded-lg bg-slate-800/80 p-2 text-[11px] text-slate-400">
                    <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                      <Lock className="h-3 w-3 text-emerald-400" /> Anti-Lockout Bật
                    </div>
                    <p className="mt-0.5 leading-snug">Tài khoản Admin luôn được bảo vệ</p>
                  </div>
                </div>

                {/* Mockup Content Stage */}
                <div className="col-span-8 bg-slate-50 p-4">
                  {activeTab === 'overview' && (
                    <div className="space-y-3">
                      <div className="flex items-center justify-between">
                        <h3 className="text-sm font-bold text-slate-900">Hồ sơ: Bé An (Standard User)</h3>
                        <span className="rounded bg-blue-50 px-2 py-0.5 text-[11px] font-semibold text-blue-700">
                          Preset THCS
                        </span>
                      </div>
                      <div className="grid grid-cols-2 gap-2.5">
                        <div className="rounded-xl border border-slate-200 bg-white p-3">
                          <div className="text-[11px] text-slate-500">Dùng máy hôm nay</div>
                          <div className="mt-1 text-base font-bold text-blue-600">42 / 120 phút</div>
                        </div>
                        <div className="rounded-xl border border-slate-200 bg-white p-3">
                          <div className="text-[11px] text-slate-500">Chặn Web / App / Cài đặt</div>
                          <div className="mt-1 text-base font-bold text-rose-600">14 / 3 / 1</div>
                        </div>
                      </div>
                      <div className="rounded-xl border border-slate-200 bg-white p-3">
                        <div className="mb-2 text-xs font-semibold text-slate-700">Top ứng dụng hôm nay</div>
                        <div className="space-y-1.5 text-xs">
                          <div className="flex justify-between">
                            <span>Google Chrome (chrome.exe)</span>
                            <span className="font-mono text-slate-600">28 phút</span>
                          </div>
                          <div className="flex justify-between">
                            <span>Microsoft Word (winword.exe)</span>
                            <span className="font-mono text-emerald-600">14 phút</span>
                          </div>
                        </div>
                      </div>
                    </div>
                  )}

                  {activeTab === 'users' && (
                    <div className="space-y-3">
                      <div className="flex items-center justify-between">
                        <h3 className="text-sm font-bold text-slate-900">Quản lý User Windows (SID)</h3>
                        <span className="rounded-md bg-emerald-600 px-2 py-1 text-[11px] font-semibold text-white">
                          + Tạo Standard User
                        </span>
                      </div>
                      <div className="space-y-2 text-xs">
                        <div className="flex items-center justify-between rounded-xl border border-slate-200 bg-white p-2.5">
                          <div>
                            <div className="font-bold text-slate-900">Admin (Cha Mẹ)</div>
                            <div className="font-mono text-[10px] text-slate-400">Administrators • Anti-Lockout</div>
                          </div>
                          <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-700">
                            Được bảo vệ
                          </span>
                        </div>
                        <div className="flex items-center justify-between rounded-xl border border-blue-200 bg-blue-50/40 p-2.5">
                          <div>
                            <div className="font-bold text-slate-900">be_an (Bé An)</div>
                            <div className="font-mono text-[10px] text-slate-500">Standard User • Đang giám sát</div>
                          </div>
                          <span className="rounded-full bg-blue-100 px-2 py-0.5 text-[11px] font-semibold text-blue-700">
                            Đang chặn
                          </span>
                        </div>
                      </div>
                    </div>
                  )}

                  {activeTab === 'domains' && (
                    <div className="space-y-3">
                      <h3 className="text-sm font-bold text-slate-900">Website & Chống vượt rào</h3>
                      <div className="flex flex-wrap gap-1.5 text-[11px]">
                        {['Anti-DoH', 'Anti-VPN / Proxy', 'Mạng xã hội', 'Giải trí & Video', 'Game Online'].map((p) => (
                          <span key={p} className="rounded-full bg-blue-50 px-2.5 py-1 font-semibold text-blue-700">
                            ✓ {p}
                          </span>
                        ))}
                      </div>
                      <div className="rounded-xl border border-slate-200 bg-white p-3 text-xs text-slate-600">
                        WFP tự động ngắt kết nối cổng <code className="font-mono text-slate-900">443 UDP (QUIC)</code> và các
                        cổng VPN <code className="font-mono text-slate-900">1194 / 51820 / 500 / 4500</code> đối với tài khoản
                        trẻ em.
                      </div>
                    </div>
                  )}

                  {activeTab === 'apps' && (
                    <div className="space-y-3">
                      <h3 className="text-sm font-bold text-slate-900">Kiểm soát phần mềm theo .EXE</h3>
                      <div className="space-y-2 text-xs">
                        <div className="flex items-center justify-between rounded-xl border border-slate-200 bg-white p-2.5">
                          <div>
                            <div className="font-bold">RobloxPlayerBeta.exe</div>
                            <div className="text-[11px] text-slate-500">Nhóm Game • Chống đổi tên shortcut</div>
                          </div>
                          <span className="rounded bg-rose-50 px-2 py-0.5 font-semibold text-rose-700">Khóa hẳn</span>
                        </div>
                        <div className="flex items-center justify-between rounded-xl border border-slate-200 bg-white p-2.5">
                          <div className="flex items-center gap-1.5">
                            <Clock className="h-3.5 w-3.5 text-amber-500" />
                            <div>
                              <div className="font-bold">Bộ cài .msi / setup.exe</div>
                              <div className="text-[11px] text-slate-500">Downloads / Temp • Standard User</div>
                            </div>
                          </div>
                          <span className="rounded bg-amber-50 px-2 py-0.5 font-semibold text-amber-700">Đang chặn</span>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

