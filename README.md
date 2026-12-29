# OpenGuard Kids - Hệ thống Quản lý Máy tính Trẻ em
Link Github của nhóm: https://github.com/qici1704/-MMT---AppQuanLyTreEm

## 1. Yêu cầu môi trường & tài khoản demo

- **2 máy Windows 10/11 (x64) cùng Wi-Fi / LAN** *(hoặc 1 máy thật + 1 VM chế độ **Bridged Adapter**)*.
- Cả 2 máy cài **Python 3.11–3.13 (64-bit)** (khuyến nghị **3.13**), tích **`Add python.exe to PATH`**; tắt Microsoft Store alias cho `python.exe` / `python3.exe`. *Không dùng Python 3.14/3.15.*
- Đặt thư mục mã nguồn ở đường dẫn không dấu (ví dụ `C:\OpenGuardKids`).
- **Máy 2 (máy trẻ)** cần 1 tài khoản **Administrator** (chỉ dùng khi cài đặt) và 1 tài khoản **Standard User** (không thuộc `Administrators`) dành cho trẻ.

Tài khoản demo (tự nạp khi chạy `seed.py`):

| Username | Password | Vai trò | Hồ sơ mặc định |
|---|---|---|---|
| `admin` | `Admin@12345` | `admin` | Toàn hệ thống |
| `parent1` | `Parent1@123` | `parent` | Bé An (`ch_01`, 6–11 tuổi) |
| `parent2` | `Parent2@123` | `parent` | Bé Bình (`ch_02`, 12–15 tuổi) |
| `child1` | `Child1@123` | `child-view` | Báo cáo & audit của `ch_01` |
| `child2` | `Child2@123` | `child-view` | Báo cáo & audit của `ch_02` |

---

## 2. Cài đặt trên máy sạch (≤ 15 phút)

### Bước 1 - Máy 1 (Server & Dashboard Phụ huynh)
1. Chuột phải **`scripts\start_server.bat`** → chọn **Run as administrator**.
   - Script tự tạo `.venv`, cài `server\requirements.txt`, chạy migration + `seed.py`, dò IPv4 LAN, mở Firewall TCP `8443`, sinh chứng chỉ TLS 1.2+ đúng IP và khởi chạy Server.
2. **Giữ nguyên cửa sổ này mở** và ghi lại 2 giá trị:
   - `https://<IP-MAY-1>:8443/api/v1`
   - `OGK_CERT_SHA256=<64-ky-tu-hex>`
3. Mở trình duyệt vào `https://<IP-MAY-1>:8443/dashboard` *(chấp nhận cảnh báo chứng chỉ tự ký LAN)* → đăng nhập `parent1` / `Parent1@123` → tích ô **Đồng ý cài đặt minh bạch (NĐ 13/2023)** → bấm **Tạo mã ghép 8 ký tự** (hạn 10 phút).

### Bước 2 - Máy 2 (Windows Service + Tray + DNS Proxy)
1. Kiểm tra thông mạng tới Máy 1 (PowerShell):
   ```powershell
   Test-NetConnection -ComputerName <IP-MAY-1> -Port 8443
   ```
   Cần thấy `TcpTestSucceeded : True`.

2. Mở **PowerShell (Run as Administrator)** tại thư mục gốc dự án để cài dịch vụ:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\agent\install_service.ps1 `
       -ServerUrl "https://<IP-MAY-1>:8443/api/v1" `
       -CertSha256 "<64-KY-TU-HEX>" `
       -EnrollCode "<MA-8-KY-TU>"
   ```
   Script tự tạo `.venv`, cài `agent\requirements.txt`, lưu `C:\ProgramData\OpenGuardKids\config.json`, khóa ACL chỉ cho `SYSTEM` & `Administrators`, ghép đôi thiết bị, đăng ký Windows Service `OpenGuardKidsAgent` (`LocalSystem`, tự khởi động lại sau 5s) và Scheduled Task `OpenGuardKidsTray` (`AtLogOn`).

3.Chạy lệnh sau đó lấy giá trị ở cột **`Name`** (Ví dụ `Ethernet` hoặc `Wi-fi`) để điền vào <TEN-CARD-MANG> ở dưới (Ví dụ: Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses "127.0.0.1")
   ```powershell
   Get-NetAdapter | Where-Object Status -eq "Up"
   ```
Trỏ DNS card mạng về `127.0.0.1`, tạm tắt IPv6 *(tránh DNS IPv6 từ router đi vòng qua `127.0.0.1:53`)* — thay `<TEN-CARD-MANG>` bằng giá trị cột **`Name`** của lệnh `Get-NetAdapter`ở trên và tắt **Use secure DNS (DoH)** trên trình duyệt (`chrome://settings/security` hoặc `edge://settings/privacy`), sau đó đóng mở lại trình duyệt:
   ```powershell
   Set-DnsClientServerAddress -InterfaceAlias "<TEN-CARD-MANG>" -ServerAddresses "127.0.0.1"
   Disable-NetAdapterBinding -Name "<TEN-CARD-MANG>" -ComponentID ms_tcpip6
   Clear-DnsClientCache
   ```

4. Kiểm tra kết quả & đăng nhập tài khoản **Standard User** của trẻ:
   ```powershell
   Get-Service OpenGuardKidsAgent
   sc.exe qfailure OpenGuardKidsAgent
   icacls C:\ProgramData\OpenGuardKids
   ```
   - Kỳ vọng: Service `Running`, `RESTART` sau `5000` ms, ACL chỉ còn `SYSTEM` và `BUILTIN\Administrators`.
   - Khi đăng nhập tài khoản trẻ: biểu tượng khiên **OpenGuard Kids** hiện ở khay hệ thống (NT1); tài khoản trẻ không mở/sửa được `C:\ProgramData\OpenGuardKids\agent.db`. *(Nếu không có Tray chạy, Service tự dừng sau 30 giây theo yêu cầu chống chạy ẩn F5.)*
   - Trên Dashboard Máy 1 bấm **Làm mới** → thiết bị chuyển trạng thái **Online**.
   - Cổng minh bạch cho trẻ (xem báo cáo & lịch sử luật): `https://<IP-MAY-1>:8443/child/login` *(tài khoản demo: `child1` / `Child1@123`)*.

### Gỡ cài đặt & khôi phục mạng
- **Máy 1** *(Nhấn CTRL + C cho tới khi hiện `Terminate batch job (Y/N)` chọn Y xong tắt cửa sổ `start_server.bat` là dừng; muốn dọn sạch thì xóa rule Firewall rồi xóa thư mục dự án)*:
  ```powershell
  Remove-NetFirewallRule -DisplayName "OpenGuardKids 8443" -ErrorAction SilentlyContinue
  ```
- **Máy 2** *(PowerShell Admin)*:
  ```powershell
  .\agent\install_service.ps1 -Uninstall -PurgeData
  Set-DnsClientServerAddress -InterfaceAlias "<TEN-CARD-MANG>" -ResetServerAddresses
  Enable-NetAdapterBinding -Name "<TEN-CARD-MANG>" -ComponentID ms_tcpip6
  Clear-DnsClientCache
  ```

> *Khi muốn ghép lại mã mới:* dùng `scripts\reset_agent.bat` để xóa `agent.db` khi ghép lại mã mới.

---

## 3. Chạy kiểm thử tự động (`pytest`)

Cài cả `server\requirements.txt` và `agent\requirements.txt` vào `.venv`, sau đó chạy:
```powershell
.\.venv\Scripts\pytest.exe -v
```
