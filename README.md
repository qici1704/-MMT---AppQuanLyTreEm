# OpenGuard Kids — Hệ thống Quản lý Máy tính Trẻ em

> Tài liệu giao tiếp đầy đủ: [docs/api_contract.md](docs/api_contract.md) · Chính sách quyền riêng tư: [docs/PRIVACY.md](docs/PRIVACY.md) · Mô hình mối đe dọa: [docs/THREATMODEL.md](docs/THREATMODEL.md).

## 1. Cấu trúc thư mục
- `server/` — Máy chủ FastAPI + SQLite (WAL), Alembic migrations, seed demo, HTTPS/WSS TLS 1.2+.
- `dashboard/` — Giao diện Dashboard phụ huynh (`/dashboard`) và cổng báo cáo cho trẻ (`/child/report`) bằng Jinja2 + HTMX, chạy offline không cần CDN.
- `agent/service/`, `agent/tray/`, `agent/install_service.ps1` — Windows Service, đồng hồ đơn điệu, chặn ứng dụng, khóa máy, WebSocket client, Tray UI và script cài/gỡ dịch vụ.
- `agent/dns/` — DNS proxy cục bộ `127.0.0.1:53`, SafeSearch, lọc nhóm độ tuổi, danh mục miền & DoH.
- `scripts/` — Bộ script chạy nhanh 1 chạm cho 2 máy (`start_server.bat`, `start_child.bat`, `reset_agent.bat`).
- `tests/` — Bộ unit test và integration test E2E (Agent + DNS + FastAPI Server qua HTTPS/WSS thật), kèm ảnh chụp kết quả chạy (`tests/pytest_results.png`).
- `docs/api_contract.md` — Hợp đồng REST API, WebSocket & IPC giữa các thành phần.
- `docs/PRIVACY.md` — Chính sách quyền riêng tư (bảng 4 cột chuẩn F3 + bản dễ hiểu cho trẻ).
- `docs/THREATMODEL.md` — Mô hình mối đe dọa STRIDE (12 mục, gồm kịch bản stalkerware) và Checklist OWASP ASVS.

---

## 2. Yêu cầu môi trường trước khi cài đặt (2 máy Windows cùng Wi-Fi / LAN)

Hệ thống thiết kế để chạy mượt trên **2 máy tính Windows 10/11 (x64) riêng biệt cùng mạng Wi-Fi/LAN** *(hoặc 1 máy thật + 1 máy ảo để chế độ mạng **Bridged Adapter**)*:
- **Máy 1 (Máy chủ & Dashboard Phụ huynh):** chạy Server HTTPS/WSS cổng `8443` và mở Dashboard (có thể mở thêm trên điện thoại cùng Wi-Fi).
- **Máy 2 (Máy tính của Học sinh):** chạy Windows Agent, DNS Proxy cục bộ (`127.0.0.1:53`) và Tray UI.

### 3 điều bắt buộc kiểm tra trước khi cài trên CẢ 2 MÁY
1. **Phiên bản Python:** Cài **Python 3.11 – 3.13 (64-bit)** (khuyến nghị **Python 3.13**), tích chọn **`Add python.exe to PATH`** khi cài.
   - *Lưu ý quan trọng:* **KHÔNG** dùng bản thử nghiệm Python 3.14/3.15 alpha (dễ lỗi cài `pywin32`, `cryptography`).
   - Tắt Microsoft Store alias để lệnh `python` không nhảy sang Store: vào **Start → Manage app execution aliases** → tắt **`python.exe`** và **`python3.exe`**.
2. **Đường dẫn thư mục không dấu tiếng Việt:** Đặt mã nguồn tại đường dẫn ngắn, không dấu (ví dụ `C:\OpenGuardKids`).
3. **Tài khoản demo có sẵn sau khi chạy `seed.py`:**

| Username | Password | Vai trò | Hồ sơ mặc định |
|---|---|---|---|
| `admin` | `Admin@12345` | `admin` | Toàn hệ thống |
| `parent1` | `Parent1@123` | `parent` | Bé An (`ch_01`, 6–11 tuổi) |
| `parent2` | `Parent2@123` | `parent` | Bé Bình (`ch_02`, 12–15 tuổi) |
| `child1` | `Child1@123` | `child-view` | Chỉ xem báo cáo & audit của `ch_01` |
| `child2` | `Child2@123` | `child-view` | Chỉ xem báo cáo & audit của `ch_02` |

---

## 3. Hướng dẫn cài đặt & chạy nhanh bằng 1 chạm (Khuyên dùng cho Demo / 2 máy LAN)

Cách này đã tự động hóa toàn bộ các bước hay gây lỗi thực tế (kiểm tra Python 3.11–3.13, tự lưu `config.json` kèm đuôi `/api/v1`, mở Firewall, tự reset `agent.db` khi ghép mã mới, bật Tray + Agent song song không bị timeout 30s và tự trả DNS về DHCP khi tắt).

### Trên Máy 1 (Máy chủ & Phụ huynh)
1. Mở thư mục dự án → vào `scripts\` → chuột phải **`start_server.bat`** → chọn **Run as administrator**.
2. Script tự tạo `.venv`, cài `server\requirements.txt`, chạy migration + `seed.py`, tự dò **IPv4 LAN** (ví dụ `192.168.1.129`), mở cổng Firewall `8443`, sinh chứng chỉ TLS đúng IP và khởi chạy Server.
3. **Giữ nguyên cửa sổ này mở** và copy 2 thông tin:
   - Địa chỉ Server: `https://<IP-MAY-1>:8443/api/v1`
   - Dấu vân tay chứng chỉ 64 ký tự hex: `OGK_CERT_SHA256=...`
4. Mở trình duyệt vào `https://<IP-MAY-1>:8443/dashboard` *(bấm **Nâng cao / Advanced → Tiếp tục** với chứng chỉ tự ký LAN)* → đăng nhập `parent1` / `Parent1@123` → tại **Tổng quan & Máy tính**, tích ô **Đồng ý cài đặt minh bạch (NĐ 13/2023)** → bấm **Tạo mã ghép 8 ký tự**.

### Trên Máy 2 (Máy tính của Học sinh)
1. **Kiểm tra thông mạng tới Máy 1** (mở PowerShell):
   ```powershell
   Test-NetConnection -ComputerName <IP-MAY-1> -Port 8443
   ```
   Chỉ tiếp tục khi dòng `TcpTestSucceeded` báo **`True`**.
2. **Tắt DNS-over-HTTPS (Secure DNS)** trên trình duyệt máy học sinh để trình duyệt đi qua DNS Proxy cục bộ `127.0.0.1:53`:
   - Chrome: `chrome://settings/security` → tắt **Sử dụng DNS an toàn (Use secure DNS)**.
   - Edge: `edge://settings/privacy` → tắt **Use secure DNS**.
3. Vào `scripts\` → nháy đúp **`start_child.bat`** (bấm **Yes** cho quyền Administrator):
   - Nhập URL Server (`https://<IP-MAY-1>:8443/api/v1`), dán `OGK_CERT_SHA256` 64 ký tự và nhập **Mã ghép 8 ký tự** vừa tạo trên Máy 1 *(từ lần chạy thứ 2 trở đi, script đọc lại từ `C:\ProgramData\OpenGuardKids\config.json` nên chỉ cần nhấn Enter)*.
   - Nhấn **Enter** (`Y`) khi được hỏi có trỏ DNS về `127.0.0.1` hay không.
4. **Xác nhận thành công:**
   - Góc phải dưới màn hình Máy 2 hiện **biểu tượng khiên xanh OpenGuard Kids** + thông báo khởi động (NT1).
   - Trên Dashboard Máy 1 bấm **Làm mới** → máy Học sinh chuyển sang huy hiệu xanh **Online**.
5. **Khi kết thúc phiên demo:** Nhấn `Ctrl + C` tại cửa sổ `start_child.bat` — script tự tắt Tray và tự khôi phục DNS về tự động (DHCP).

> **Khi cần ghép lại mã mới hoặc sau khi bấm Thu hồi (Revoke) thiết bị:** Nháy đúp **`scripts\reset_agent.bat`** trên Máy 2 để dọn sạch `C:\ProgramData\OpenGuardKids\agent.db` và khôi phục DNS, sau đó chạy lại `scripts\start_child.bat`.

---

## 4. Cài đặt thủ công & Cài đặt chính thức dạng Windows Service (≤ 15 phút)

### Bước 1: Tạo `.venv`, cài thư viện và chạy Máy 1 (Server)
Mở PowerShell tại thư mục gốc dự án trên **Máy 1**:
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r server\requirements.txt
.\.venv\Scripts\alembic.exe -c server\alembic.ini upgrade head
.\.venv\Scripts\python.exe server\seed.py
```

Mở cổng Firewall `8443` (1 lần duy nhất, PowerShell **Run as Administrator**):
```powershell
New-NetFirewallRule -DisplayName "OpenGuardKids 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow
```

Khởi chạy Server HTTPS/WSS TLS 1.2+ *(thay `<IP-MAY-1>` bằng IPv4 LAN từ lệnh `ipconfig`; nếu đổi IP mạng thì xóa thư mục `server\certs` trước để tạo lại cert đúng IP)*:
```powershell
.\.venv\Scripts\python.exe server\run_tls.py --lan-ip <IP-MAY-1>
```
*(Nếu chỉ phát triển nhanh 1 máy ở chế độ HTTP để xem Swagger UI tại `http://127.0.0.1:8000/docs`, dùng `.\.venv\Scripts\uvicorn.exe server.main:app --reload`.)*

### Bước 2A: Cài đặt chính thức dạng Windows Service + Tray trên Máy 2 (dành cho triển khai thật với Standard User)
Máy 2 cần có 1 tài khoản **Administrator** (chỉ dùng lúc cài đặt) và 1 tài khoản **Standard User** (không thuộc `Administrators`) dành cho trẻ.

1. Mở **PowerShell với quyền Administrator** tại thư mục gốc dự án trên Máy 2:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\agent\install_service.ps1 `
    -ServerUrl "https://<IP-MAY-1>:8443/api/v1" `
    -CertSha256 "<64-KY-TU-HEX-TU-MAY-1>" `
    -EnrollCode "<MA-8-KY-TU>"
```
Script tự tạo `.venv`, cài `agent\requirements.txt`, lưu `C:\ProgramData\OpenGuardKids\config.json`, khóa ACL `C:\ProgramData\OpenGuardKids` chỉ cho `SYSTEM` & `Administrators`, ghép đôi `--enroll`, đăng ký Windows Service `OpenGuardKidsAgent` (`LocalSystem`, tự khởi động lại sau 5 giây qua SCM) và Scheduled Task `OpenGuardKidsTray` (`AtLogOn` cho `BUILTIN\Users`).

2. Xem đúng tên card mạng đang hoạt động (`Wi-Fi` hoặc `Ethernet`) và trỏ DNS về `127.0.0.1`:
```powershell
Get-NetAdapter | Where-Object Status -eq "Up"
Set-DnsClientServerAddress -InterfaceAlias "<TEN-CARD-MANG>" -ServerAddresses "127.0.0.1"
Clear-DnsClientCache
```

3. Kiểm tra Service, ACL và đăng nhập tài khoản **Standard User** của trẻ:
```powershell
Get-Service OpenGuardKidsAgent
sc.exe qfailure OpenGuardKidsAgent
icacls C:\ProgramData\OpenGuardKids
```
- Kỳ vọng: `Running`, `RESTART` sau `5000` ms, ACL chỉ còn `SYSTEM` và `BUILTIN\Administrators`.
- Đăng nhập tài khoản trẻ: biểu tượng khiên **OpenGuard Kids** tự hiện ở khay hệ thống (NT1); trẻ không mở/sửa được `C:\ProgramData\OpenGuardKids\agent.db`.

### Bước 2B: Chạy thủ công ở chế độ Console Debug trên Máy 2
Mở 2 cửa sổ PowerShell tại thư mục gốc dự án (sau khi đã cài `agent\requirements.txt`):

- **Cửa sổ 1 (PowerShell — Run as Administrator):**
```powershell
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:OGK_SERVER_URL = "https://<IP-MAY-1>:8443/api/v1"
$env:OGK_CERT_SHA256 = "<64-KY-TU-HEX-TU-MAY-1>"

# Ghép đôi lần đầu (thêm --reset nếu ghép lại máy cũ để tự dọn agent.db)
.\.venv\Scripts\python.exe -m agent.service.service --enroll <MA-8-KY-TU> --reset

# Chạy Agent + DNS Proxy thật trên cổng 53
.\.venv\Scripts\python.exe -m agent.service.service --console --dns-port 53
```
- **Cửa sổ 2 (PowerShell thường — bật NGAY trước hoặc trong vòng 30 giây sau khi chạy Cửa sổ 1 để không dính `tray_timeout`):**
```powershell
.\.venv\Scripts\python.exe -m agent.tray.tray_app
```
> **Lưu ý về cấu hình bền vững:** Biến `$env:OGK_*` chỉ tồn tại trong cửa sổ PowerShell hiện tại. Để mở cửa sổ mới không phải gán lại, hãy chạy qua `scripts\start_child.bat` (script tự lưu vào `C:\ProgramData\OpenGuardKids\config.json`).

### Gỡ cài đặt & khôi phục mạng trên Máy 2
Mở PowerShell **Run as Administrator**:
```powershell
# Gỡ Windows Service & autostart Tray, xóa luôn C:\ProgramData\OpenGuardKids
.\agent\install_service.ps1 -Uninstall -PurgeData

# Khôi phục DNS card mạng về tự động (DHCP)
Set-DnsClientServerAddress -InterfaceAlias "<TEN-CARD-MANG>" -ResetServerAddresses
Clear-DnsClientCache
```

---

## 5. Xử lý nhanh các lỗi hay gặp khi triển khai thực tế

| Triệu chứng / Thông báo lỗi | Nguyên nhân | Cách khắc phục ngay |
|---|---|---|
| `[WinError 10061] No connection could be made` | Server trên Máy 1 chưa chạy, IP LAN bị đổi, hoặc mở PowerShell mới làm mất `$env:OGK_SERVER_URL` khiến Agent gọi về `localhost` | 1) Kiểm tra Máy 1 đang chạy `run_tls.py` và mở Firewall `8443`.<br>2) Trên Máy 2 chạy `Test-NetConnection -ComputerName <IP-MAY-1> -Port 8443` phải ra `True`.<br>3) Dùng `scripts\start_child.bat` để lưu cố định URL vào `C:\ProgramData\OpenGuardKids\config.json`. |
| `POST https://<IP>:8443/heartbeat -> 404 Not Found` | `OGK_SERVER_URL` bị thiếu đuôi `/api/v1` | Đặt đúng `https://<IP-MAY-1>:8443/api/v1` (`start_child.bat` tự bổ sung `/api/v1` nếu bạn quên). |
| `HTTP 403 (forbidden): Sự kiện chứa device_id hoặc child_id không khớp` hoặc `device_revoked` | Còn sót `agent.db` cũ tại `C:\ProgramData\OpenGuardKids\agent.db` sau khi thu hồi hoặc đổi mã ghép | Chạy `scripts\reset_agent.bat` (hoặc `python -m agent.service.service --enroll <MA-MOI> --reset`). |
| Agent tự dừng sau 30 giây (`tray_timeout`) & Dashboard chuyển `Offline` | Chưa bật `agent.tray.tray_app` trong vòng 30 giây (cơ chế chống chạy ẩn bắt buộc NT1/F5) | Dùng `scripts\start_child.bat` để tự bật cả 2 cùng lúc, hoặc bật cửa sổ `tray_app` trước/song song trong < 30 giây. |
| PowerShell 5.1 in khung chữ đỏ `RemoteException` & lỗi dấu tiếng Việt | PowerShell 5.1 tô đỏ mọi log `[INFO]` trên `stderr` của Python — **không phải lỗi** | Nhìn nhãn `[INFO]` (bình thường) vs `[ERROR]` (lỗi thật); chạy `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8` trước lệnh Python. |
| Trình duyệt Máy 2 vẫn vào được trang đã chặn | Chưa tắt **Use secure DNS (DoH)**, chưa trỏ đúng tên card mạng (`Wi-Fi` vs `Ethernet`), hoặc còn cache DNS cũ | Tắt Secure DNS trong Chrome/Edge, kiểm tra `Get-DnsClientServerAddress` phải là `127.0.0.1`, chạy `Clear-DnsClientCache` rồi thử trên tab ẩn danh mới. |
| Lỗi `CertificatePinningError` | Chứng chỉ TLS trên Máy 1 vừa được sinh lại (khác SHA-256 cũ) | Copy lại `OGK_CERT_SHA256` mới nhất từ cửa sổ Máy 1 và dán lại vào Máy 2. |

---

## 6. Chạy kiểm thử tự động (`pytest`)

Chạy bộ test Server, Dashboard, Child Portal & DNS:
```powershell
.\.venv\Scripts\pytest.exe -v tests\unit\test_server_core.py tests\unit\test_server_part1_extended.py tests\unit\test_dashboard_ui.py tests\unit\test_child_report_ui.py tests\unit\test_dns_proxy.py
```

Chạy toàn bộ bộ test của cả nhóm (yêu cầu đã cài cả `server\requirements.txt` và `agent\requirements.txt`):
```powershell
.\.venv\Scripts\pytest.exe -v
```
