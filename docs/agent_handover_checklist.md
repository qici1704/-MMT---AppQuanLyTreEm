# Checklist bàn giao & nghiệm thu trên máy ảo sạch — Người 1 (Mốc 5)

Dùng checklist này khi cài đặt thử trên máy ảo **Windows 10/11 (x64) sạch** để xác nhận tiêu chí ≤ 15 phút, ghi số đo thực tế cho M5–M6 và chụp ảnh minh chứng nộp bài.

---

## 1. Chuẩn bị trước khi bấm giờ
- [ ] Máy ảo Windows 10/11 (x64) có 2 tài khoản: 1 **Administrator** (cài đặt) và 1 **Standard User** (tài khoản trẻ, không thuộc nhóm `Administrators`).
- [ ] Đã cài Python 3.11+ (tích chọn `Add python.exe to PATH`).
- [ ] Server `OGK-Server` đang chạy HTTPS (TLS 1.2+) và truy cập được từ máy ảo.
- [ ] Đã chuẩn bị sẵn: `-ServerUrl`, `-CertSha256` (64 ký tự hex), và `-EnrollCode` (8 ký tự còn hạn 10 phút).

## 2. Cài đặt ≤ 15 phút (bấm giờ)
- [ ] Bắt đầu bấm giờ lúc: `____:____`
- [ ] Chạy `.\agent\install_service.ps1 -ServerUrl ... -CertSha256 ... -EnrollCode ...` bằng PowerShell Admin.
- [ ] Trỏ DNS card mạng về `127.0.0.1` (`Set-DnsClientServerAddress`) và chạy `Clear-DnsClientCache`.
- [ ] Kiểm tra `Get-Service OpenGuardKidsAgent` → `Running` và `sc.exe qfailure OpenGuardKidsAgent` → `RESTART` sau `5000` ms.
- [ ] Kiểm tra `icacls C:\ProgramData\OpenGuardKids` → chỉ `SYSTEM` và `BUILTIN\Administrators`.
- [ ] Kết thúc bấm giờ lúc: `____:____` · Tổng thời gian cài: `____ phút` (mục tiêu `≤ 15 phút`).

## 3. Kiểm tra trên tài khoản trẻ (Standard User, non-Admin)
- [ ] Đăng nhập tài khoản trẻ → biểu tượng khiên **OpenGuard Kids** tự hiện trên khay hệ thống (không bật cửa sổ console).
- [ ] Thử mở/sửa `C:\ProgramData\OpenGuardKids\agent.db` bằng tài khoản trẻ → bị từ chối quyền (Access Denied).
- [ ] Kiểm tra cửa sổ *Xem trạng thái & thời gian còn lại*, *Ứng dụng này ghi nhận gì về em*.
- [ ] Chụp ảnh minh chứng: icon Tray + cửa sổ giải thích chặn app/web + ACL `ProgramData`.

## 4. Đo đạc thực tế phụ lục M5 & M6 (điền sang `docs/appendix_m5_m6.md`)
- [ ] **M5.1 (Mất mạng):** Ngắt mạng 3 phút → quota & chặn cục bộ vẫn chạy → bật lại → ghi thời gian phục hồi: `____ s`.
- [ ] **M5.2 (Tắt server):** Tắt server 3 phút → agent không crash → bật lại → ghi thời gian đồng bộ lại: `____ s`.
- [ ] **M5.3 (Kill service):** `taskkill /F /PID <pid>` → SCM tự restart sau ~5s, Tray nối lại Pipe → ghi thời gian phục hồi: `____ s`.
- [ ] **M6 (Lùi đồng hồ 3 giờ):** `Set-Date -Date (Get-Date).AddHours(-3)` → xác nhận thời gian còn lại **không tăng**, có cảnh báo trên Tray và bản ghi `clock_tamper_detected` phía server → khôi phục giờ (`w32tm /resync /force`).
- [ ] Chụp ảnh kết quả chạy `.\.venv\Scripts\python.exe -m pytest -v` (100% PASS).

## 5. Kiểm tra gỡ cài đặt sạch (NT1)
- [ ] Chạy `.\agent\install_service.ps1 -Uninstall -PurgeData` bằng PowerShell Admin.
- [ ] Xác nhận không còn service `OpenGuardKidsAgent`, không còn Scheduled Task `OpenGuardKidsTray`, đã xóa `C:\ProgramData\OpenGuardKids`.
- [ ] Khôi phục DNS card mạng (`Set-DnsClientServerAddress ... -ResetServerAddresses`).

## 6. Đóng gói phần Người 1 vào hồ sơ chung
- [ ] Điền số đo M5–M6 từ mục 4 vào `docs/appendix_m5_m6.md` để ghép vào `docs/BaoCaoKyThuatMang.pdf`.
- [ ] Bổ sung mục mô tả kiến trúc Agent + tỷ lệ đóng góp vào `docs/BaoCao.docx`.
- [ ] Khai báo sử dụng công cụ AI phần Agent vào `docs/AI_USAGE.md`.
- [ ] Phối hợp Người 3 quay đoạn demo Windows Agent cho `demo/video.mp4`.
