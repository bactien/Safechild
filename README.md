# Safechild (WebGuard) — Phần mềm chặn website theo từng User Windows

**Safechild (WebGuard)** là giải pháp kiểm soát truy cập website HTTP/HTTPS/QUIC trên Windows 10/11 theo từng **Windows User SID**. Phần mềm chạy nền dưới dạng Windows Service (`LOCAL SYSTEM`), giúp chặn danh sách tên miền chỉ định đối với **Standard User** (hoặc tài khoản phụ được chọn), trong khi **tài khoản chính (Administrator / Whitelist)** vẫn truy cập Internet hoàn toàn bình thường với độ trễ 0ms.

---

## 1. Tính năng nổi bật

- **Tách biệt hoàn toàn theo Windows User SID (Không sửa file `hosts`)**:
  - Dùng **Windows Filtering Platform (WFP)** tầng `FWPM_LAYER_ALE_AUTH_CONNECT_V4` & `V6` với điều kiện `FWPM_CONDITION_ALE_USER_ID`.
  - Chặn kết nối trực tiếp ở các cổng `80, 443, 8080, 8443, 853` (TCP) và `443, 853` (UDP — chặn **HTTP/3 QUIC** và **DNS-over-QUIC**) đối với user mục tiêu.
  - Tài khoản chính (`Administrator` / `PrimaryAdminUser` / `WhitelistedUsers`) không khớp điều kiện WFP nên đi thẳng ra Internet.
- **Local HTTP/HTTPS-SNI Filtering Proxy (`127.0.0.1:18443`)**:
  - Xác thực chủ sở hữu kết nối qua `GetExtendedTcpTable` → `OpenProcessToken` → `SID`.
  - Lọc cả HTTP `Host`, HTTPS `CONNECT`, và **TLS `ClientHello` SNI** (ngăn lách luật bằng cách gọi IP trực tiếp), không cần cài Root CA giả mạo.
  - Tự động đồng bộ & sao lưu `HKEY_USERS\<SID>\...\Internet Settings` cho riêng user bị chặn, khôi phục nguyên trạng khi tắt/gỡ.
- **Chống tắt, chống sửa & Anti-Lockout**:
  - Service `LOCAL SYSTEM` khóa DACL không cho Standard User dừng/gỡ.
  - Thư mục `C:\ProgramData\WebGuard` khóa NTFS ACL chỉ cho phép `SYSTEM` và `Administrators`.
  - Hỗ trợ chế độ chọn chặn tài khoản phụ tùy chỉnh (`--allow-admin`) nhưng luôn bảo vệ tài khoản chính khỏi tự khóa (`Anti-Lockout`).
- **Giao diện Quản trị UAC (`WebGuardManager.exe`) & Bộ kiểm thử thực tế (`test-user`)**:
  - Nhúng manifest `requireAdministrator` — Standard User không thể mở.
  - Quản lý danh sách chặn, chọn phạm vi user, xem log trực tiếp, chạy `selftest` và `test-user` ngay trên UI.

---

## 2. Kiến trúc hệ thống

```text
[Trình duyệt / Ứng dụng]
       │
       ├──► Tài khoản chính (Admin / Whitelist / Anti-Lockout)
       │         └─► Không khớp WFP ALE_USER_ID ──► Đi thẳng Internet (0ms overhead)
       │
       └──► Tài khoản mục tiêu (Standard User / User được chọn theo SID)
                 ├─► Kết nối trực tiếp ra ngoài (TCP 80/443/8080/8443/853, UDP 443/853)
                 │         └─► WFP ALE_AUTH_CONNECT_V4/V6 ──► [BLOCK] (Chống tắt proxy & QUIC)
                 └─► Loopback 127.0.0.1:18443 (WebGuard Local SNI Proxy)
                           ├─► Kiểm tra SID chủ socket (GetExtendedTcpTable -> TokenUser)
                           ├─► Khớp domain chặn (HTTP Host / CONNECT / TLS SNI) ──► [403 / Drop + Log]
                           └─► Domain hợp lệ ──► Chuyển tiếp tới Internet
```

---

## 3. Build, Đóng gói & Cài đặt

Yêu cầu: Windows 10/11 (x64), [.NET 7.0 SDK](https://dotnet.microsoft.com/download/dotnet/7.0) (chỉ cần khi build từ mã nguồn; bản Release chạy trực tiếp nếu máy có .NET 7 Runtime hoặc build với `-SelfContained`).

```powershell
# 1. Build cả WebGuard.exe (Service + CLI) và WebGuardManager.exe (Admin UAC GUI)
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1

# Hoặc build bản độc lập (không cần máy đích cài sẵn .NET 7)
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1 -SelfContained

# 3. Đóng gói bộ cài Windows chuẩn Inno Setup 6 (dist\Safechild-Setup-v1.0.0-x64.exe + .sha256)
powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1

# 4. Cài đặt Service (chạy PowerShell với quyền Administrator)
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1

# 5. Gỡ cài đặt (thêm -Purge để xóa sạch config và log)
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
```

### Website giới thiệu & hướng dẫn cài đặt (Vercel)
Mã nguồn website đặt tại thư mục `website/` (Vite + React + Tailwind CSS, cấu hình sẵn `website/vercel.json`):
```powershell
cd website
npm install
npm run build
# Deploy lên Vercel (chỉ định Root Directory là website/ hoặc chạy vercel --prod trong website/)
```

---

## 4. Lệnh CLI quản trị nhanh (Administrator)

```powershell
"C:\Program Files\WebGuard\WebGuard.exe" add facebook.com tiktok.com youtube.com
"C:\Program Files\WebGuard\WebGuard.exe" remove youtube.com
"C:\Program Files\WebGuard\WebGuard.exe" list
"C:\Program Files\WebGuard\WebGuard.exe" mode all
"C:\Program Files\WebGuard\WebGuard.exe" mode users ten_user_thuong
"C:\Program Files\WebGuard\WebGuard.exe" users
"C:\Program Files\WebGuard\WebGuard.exe" logs 50
"C:\Program Files\WebGuard\WebGuard.exe" test-user ten_user facebook.com
"C:\Program Files\WebGuard\WebGuard.exe" selftest
```

Hoặc mở trực tiếp giao diện quản trị **`C:\Program Files\WebGuard\WebGuardManager.exe`** (UAC Admin).

---

## 5. Liên hệ hỗ trợ & Donate

- **Hỗ trợ kỹ thuật (Zalo)**: `0976560732` — https://zalo.me/0976560732
- **Ủng hộ phát triển (Donate / VietQR)**:
  - **Ngân hàng**: MB Bank (Quân Đội)
  - **Chủ tài khoản**: `LE XUAN TIEN`
  - **Số tài khoản**: `366936666888`
  - Mở tab **Trợ giúp & Donate** trong `WebGuardManager.exe` để quét trực tiếp mã VietQR.

---

## 6. Giấy phép

Phát hành theo giấy phép [MIT License](LICENSE).
