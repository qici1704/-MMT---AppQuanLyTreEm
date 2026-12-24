# OpenGuard Kids — Hệ thống Quản lý Máy tính Trẻ em

Đồ án môn **Mạng Máy Tính** (nhóm 3 thành viên): hệ thống quản lý thời gian sử dụng, lịch học/chơi, ứng dụng và bộ lọc web DNS minh bạch dành cho máy tính Windows của trẻ em — theo triết lý *công cụ đồng hành minh bạch, không phải phần mềm gián điệp*.

> Tài liệu giao tiếp đầy đủ: [docs/api_contract.md](docs/api_contract.md) · Phụ lục kỹ thuật M5–M6: [docs/appendix_m5_m6.md](docs/appendix_m5_m6.md) · Checklist máy ảo sạch: [docs/agent_handover_checklist.md](docs/agent_handover_checklist.md).

## 1. Kiến trúc tổng thể

```text
MÁY WINDOWS 10/11 CỦA TRẺ                         MÁY CHỦ LAN / LAB
┌──────────────────────────────┐                  ┌──────────────────────────────┐
│ Tray UI · Người 1            │                  │ Dashboard Phụ huynh · Người 2│
│ Giờ còn lại, lý do, yêu cầu  │                  │ Jinja2 + HTMX (Mobile-ready) │
└──────────────┬───────────────┘                  └──────────────┬───────────────┘
          Named Pipe                                         HTTPS
┌──────────────┴───────────────┐    HTTPS/WSS     ┌──────────────┴───────────────┐
│ Windows Service · Người 1    │◄────────────────►│ FastAPI + SQLite · Người 2   │
│ Quota, lịch 7×48, khóa, app  │  TLS 1.2+ Pin    │ Hồ sơ, luật HMAC, WS, lệnh   │
│ SQLite DPAPI & hàng đợi      │                  │ Sự kiện F3, báo cáo, audit   │
└──────────────┬───────────────┘                  └──────────────────────────────┘
       Luật DNS ↕ Sự kiện chặn
┌──────────────┴───────────────┐
│ DNS Proxy · Người 3          │
│ 127.0.0.1:53, lọc, SafeSearch│
└──────────────────────────────┘
```

### Cấu trúc thư mục
- `server/` — Máy chủ FastAPI + SQLite, Alembic migrations, seed demo, HTTPS/WSS TLS 1.2+ (**Người 2**).
- `dashboard/` — Giao diện Dashboard phụ huynh (**Người 2**, `/dashboard`) và trang báo cáo cho trẻ (**Người 3**, `/child/report`) bằng Jinja2 + HTMX, chạy offline không cần CDN.
- `agent/service/`, `agent/tray/`, `agent/install_service.ps1` — Windows Service, đồng hồ đơn điệu, chặn ứng dụng, khóa máy, WebSocket client, Tray UI và script cài/gỡ dịch vụ (**Người 1**).
- `agent/dns/` — DNS proxy cục bộ `127.0.0.1:53`, SafeSearch, lọc nhóm độ tuổi, danh mục miền & DoH (**Người 3**).
- `tests/` — Bộ unit test và integration test E2E (Agent + DNS + FastAPI Server qua HTTPS/WSS thật).
- `docs/api_contract.md` — Hợp đồng REST API, WebSocket & IPC giữa 3 thành viên.
- `docs/appendix_m5_m6.md` & `docs/agent_handover_checklist.md` — Phụ lục kỹ thuật M5–M6 và checklist cài đặt máy ảo sạch (**Người 1**).
- `docs/PRIVACY.md` — Chính sách quyền riêng tư (bảng 4 cột chuẩn F3 + bản dễ hiểu cho trẻ).
- `docs/THREATMODEL.md` — Mô hình mối đe dọa STRIDE (12 mục, gồm kịch bản stalkerware) và Checklist OWASP ASVS.

---

## 2. Hướng dẫn cài đặt & chạy nhanh (trong 15 phút)

### Yêu cầu môi trường
- Windows 10/11 (x64), **Python 3.11+** đã thêm vào `PATH` (khuyến nghị Python 3.13; đặt thư mục mã nguồn tại đường dẫn không dấu, ví dụ `C:\OpenGuardKids`).
- Máy trẻ cần có 1 tài khoản **Administrator** (chỉ dùng khi cài đặt) và 1 tài khoản **Standard User** (không thuộc `Administrators`) dành cho trẻ.

### Bước 1: Tạo môi trường ảo và cài thư viện
Mở PowerShell tại thư mục gốc của repo:
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r server\requirements.txt
.\.venv\Scripts\python.exe -m pip install -r agent\requirements.txt
```

### Bước 2: Khởi tạo cơ sở dữ liệu & nạp tài khoản demo
```powershell
.\.venv\Scripts\alembic.exe -c server\alembic.ini upgrade head
.\.venv\Scripts\python.exe server\seed.py
```

Tài khoản demo có sẵn sau khi chạy `seed.py`:

| Username | Password | Vai trò | Hồ sơ mặc định |
|---|---|---|---|
| `admin` | `Admin@12345` | `admin` | Toàn hệ thống |
| `parent1` | `Parent1@123` | `parent` | Bé An (`ch_01`, 6–11 tuổi) |
| `parent2` | `Parent2@123` | `parent` | Bé Bình (`ch_02`, 12–15 tuổi) |
| `child1` | `Child1@123` | `child-view` | Chỉ xem báo cáo & audit của `ch_01` |
| `child2` | `Child2@123` | `child-view` | Chỉ xem báo cáo & audit của `ch_02` |

### Bước 3: Chạy Máy chủ & Dashboard phụ huynh

#### Cách A — Chạy nhanh ở chế độ HTTP (phát triển / mở Swagger UI)
```powershell
.\.venv\Scripts\uvicorn.exe server.main:app --reload
```
- **Dashboard phụ huynh:** `http://127.0.0.1:8000`
- **Cổng minh bạch cho trẻ:** `http://127.0.0.1:8000/child/login` (sau khi đăng nhập tự mở `/child/report`)
- **Tài liệu Swagger API:** `http://127.0.0.1:8000/docs`

#### Cách B — Chạy HTTPS/WSS với TLS 1.2+ (dùng để nối Windows Agent trong LAN/Lab)
```powershell
.\.venv\Scripts\python.exe server\run_tls.py --lan-ip 192.168.1.10
```
Lệnh trên sẽ tự động sinh chứng chỉ RSA-2048 (`server/certs/server.crt`), khởi chạy HTTPS/WSS trên cổng `8443` và in ra dấu vân tay chứng chỉ để ghim trên Agent:
```text
[TLS] Generated self-signed cert. OGK_CERT_SHA256=<64-hex-chars>
```

### Bước 4: Cài đặt, ghép đôi & chạy Windows Agent (Người 1 + Người 3)
Đăng nhập Dashboard phụ huynh (`parent1` / `Parent1@123`) → chọn **Bé An** → bấm **Tạo mã ghép 8 ký tự** (hạn 10 phút, ví dụ `A7K9M2P4`).

#### Cách A — Cài đặt tự động dưới dạng Windows Service + Tray trên Windows sạch (≤ 15 phút)
1. Mở **PowerShell với quyền Administrator** tại thư mục gốc dự án và chạy `install_service.ps1`:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\agent\install_service.ps1 `
    -ServerUrl "https://192.168.1.10:8443/api/v1" `
    -CertSha256 "<64-hex-chars-tu-buoc-3>" `
    -EnrollCode "<MA-8-KY-TU>"
```
Tham số tùy chọn: `-DataDir` (mặc định `C:\ProgramData\OpenGuardKids`), `-PythonExe` (mặc định `python`). Script tự tạo `.venv` (nếu chưa có), cài `agent/requirements.txt`, ghi tệp `.pth` cho `pythonservice.exe`/`pythonw.exe`, tạo `config.json`, khóa ACL thư mục dữ liệu chỉ cho `SYSTEM` & `Administrators`, ghép đôi `--enroll`, đăng ký Windows Service `OpenGuardKidsAgent` (`LocalSystem`, tự khởi động lại sau 5 giây qua SCM) và Scheduled Task `OpenGuardKidsTray` (`AtLogOn` cho `BUILTIN\Users`).

2. Trỏ DNS card mạng về DNS Proxy cục bộ (`127.0.0.1:53`):
```powershell
Get-NetAdapter | Where-Object Status -eq "Up"
Set-DnsClientServerAddress -InterfaceAlias "<TEN-CARD-MANG>" -ServerAddresses "127.0.0.1"
Clear-DnsClientCache
```
*Lưu ý:* Để tránh trình duyệt vượt qua DNS Proxy bằng DNS-over-HTTPS (DoH), cần tắt DoH trong trình duyệt hoặc kiểm thử theo chính sách chặn điểm cuối DoH + canary (`use-application-dns.net`).

3. Kiểm tra Service, ACL và Tray trên **tài khoản trẻ (Standard User)**:
```powershell
Get-Service OpenGuardKidsAgent
sc.exe qfailure OpenGuardKidsAgent
icacls C:\ProgramData\OpenGuardKids
```
- Kỳ vọng: trạng thái `Running`, `RESTART` sau `5000` ms, ACL chỉ hiển thị `SYSTEM` và `BUILTIN\Administrators`.
- Đăng nhập tài khoản trẻ (không thuộc `Administrators`): biểu tượng khiên **OpenGuard Kids** tự hiện ở khay hệ thống kèm thông báo khởi động (NT1); tài khoản trẻ không thể mở/sửa `C:\ProgramData\OpenGuardKids\agent.db`.
- *Lưu ý NT1/F5:* Nếu không có phiên người dùng chạy Tray (hoặc không hiển thị được biểu tượng Tray), Service sẽ tự dừng sau 30 giây (`tray_timeout`).

#### Cách B — Chế độ console debug (phát triển / đo kiểm)
Trên máy Windows (mở hai terminal riêng trong `.venv`):
```powershell
# Terminal 1: ghép đôi (nếu chưa ghép) & chạy Agent (dùng --dns-port 5353 hoặc --no-dns nếu không có quyền cổng 53)
$env:OGK_SERVER_URL = "https://127.0.0.1:8443/api/v1"
$env:OGK_CERT_SHA256 = "<64-hex-chars-tu-buoc-3>"
.\.venv\Scripts\python.exe -m agent.service.service --enroll A7K9M2P4
.\.venv\Scripts\python.exe -m agent.service.service --console --dns-port 5353

# Terminal 2: chạy Tray UI
.\.venv\Scripts\python.exe -m agent.tray.tray_app
```

#### Gỡ cài đặt Windows Agent (NT1: không chống gỡ)
Mở PowerShell với quyền Administrator:
```powershell
# Gỡ service và autostart Tray, giữ lại dữ liệu cục bộ
.\agent\install_service.ps1 -Uninstall

# Gỡ hoàn toàn và xóa cả C:\ProgramData\OpenGuardKids
.\agent\install_service.ps1 -Uninstall -PurgeData

# Khôi phục DNS card mạng về tự động (DHCP)
Set-DnsClientServerAddress -InterfaceAlias "<TEN-CARD-MANG>" -ResetServerAddresses
```

---

## 3. Chạy kiểm thử tự động (`pytest`)

Chạy bộ test phần Server & Dashboard (Người 2):
```powershell
.\.venv\Scripts\pytest.exe -v tests\unit\test_server_core.py tests\unit\test_server_part1_extended.py tests\unit\test_dashboard_ui.py
```

Chạy toàn bộ bộ test của cả nhóm (Agent + DNS + Server + Dashboard + E2E):
```powershell
.\.venv\Scripts\pytest.exe -v
```
