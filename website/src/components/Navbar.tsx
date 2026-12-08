import { useState } from 'react';
import { Menu, X, Download, ShieldCheck } from 'lucide-react';
import { RELEASE_INFO } from '../data/releaseInfo';

const navLinks = [
  { href: '#tinh-nang', label: 'Tính năng' },
  { href: '#so-sanh', label: 'So sánh' },
  { href: '#huong-dan', label: 'Hướng dẫn cài đặt' },
  { href: '#faq', label: 'Hỏi đáp' },
  { href: '#ho-tro', label: 'Hỗ trợ & Donate' },
];

export function Navbar() {
  const [open, setOpen] = useState(false);

  return (
    <header className="sticky top-0 z-50 border-b border-slate-200/80 bg-white/85 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3 sm:px-6 lg:px-8">
        <a href="#" className="flex items-center gap-3 group">
          <img
            src="/safechild-logo.svg"
            alt="Safechild Logo"
            className="h-9 w-9 transition-transform duration-200 group-hover:scale-105"
          />
          <div>
            <div className="flex items-center gap-2">
              <span className="text-lg font-extrabold tracking-tight text-slate-950">Safechild</span>
              <span className="hidden sm:inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-700 ring-1 ring-emerald-200">
                <ShieldCheck className="h-3 w-3" /> v1.0
              </span>
            </div>
            <p className="text-[11px] font-medium text-slate-500">WebGuard Child Protection</p>
          </div>
        </a>

        <nav className="hidden items-center gap-7 md:flex">
          {navLinks.map((item) => (
            <a
              key={item.href}
              href={item.href}
              className="text-sm font-medium text-slate-600 transition-colors hover:text-blue-600"
            >
              {item.label}
            </a>
          ))}
        </nav>

        <div className="hidden items-center gap-3 md:flex">
          <a
            href="#ho-tro"
            className="rounded-lg px-3.5 py-2 text-sm font-semibold text-slate-700 transition-colors hover:bg-slate-100"
          >
            Zalo Hỗ trợ
          </a>
          <a
            href={RELEASE_INFO.releasePageUrl}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white shadow-sm shadow-blue-600/20 transition-all hover:bg-blue-700"
          >
            <Download className="h-4 w-4" />
            Tải về Windows
          </a>
        </div>

        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="rounded-lg p-2 text-slate-600 hover:bg-slate-100 md:hidden"
          aria-label="Mở menu"
        >
          {open ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </div>

      {open && (
        <div className="border-t border-slate-200 bg-white px-4 py-4 md:hidden">
          <div className="flex flex-col gap-3">
            {navLinks.map((item) => (
              <a
                key={item.href}
                href={item.href}
                onClick={() => setOpen(false)}
                className="rounded-lg px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
              >
                {item.label}
              </a>
            ))}
            <a
              href={RELEASE_INFO.releasePageUrl}
              onClick={() => setOpen(false)}
              className="mt-1 inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white"
            >
              <Download className="h-4 w-4" />
              Tải Safechild Setup (Win 10/11)
            </a>
          </div>
        </div>
      )}
    </header>
  );
}

