import { Navbar } from './components/Navbar';
import { HeroSection } from './components/HeroSection';
import { FeaturesSection } from './components/FeaturesSection';
import { ComparisonSection } from './components/ComparisonSection';
import { InstallGuideSection } from './components/InstallGuideSection';
import { FaqSection } from './components/FaqSection';
import { SupportDonateSection } from './components/SupportDonateSection';

export default function App() {
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <Navbar />
      <main>
        <HeroSection />
        <FeaturesSection />
        <ComparisonSection />
        <InstallGuideSection />
        <FaqSection />
        <SupportDonateSection />
      </main>
      <footer className="border-t border-slate-200 bg-navy-950 py-10 text-sm text-slate-400">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-4 px-4 sm:flex-row sm:px-6 lg:px-8">
          <div className="flex items-center gap-2.5">
            <img src="/safechild-logo.svg" alt="" className="h-6 w-6" />
            <span className="font-bold text-white">Safechild (WebGuard)</span>
            <span>— Mã nguồn mở MIT License</span>
          </div>
          <div className="text-xs text-slate-500">
            Bảo vệ con trẻ an toàn trên Windows 10 &amp; 11 • Zalo hỗ trợ: 0976560732
          </div>
        </div>
      </footer>
    </div>
  );
}

