# Phụ lục kỹ thuật M5 & M6 — Windows Agent (OpenGuard Kids)

Bản nháp do **Người 1** chuẩn bị để ghép vào `docs/BaoCaoKyThuatMang.pdf` theo yêu cầu mục 6 của đề `QuanLyMayTinhTreEm.md`. Các ô `<điền số đo>` được điền sau khi chạy kiểm thử thực tế trên máy ảo Windows 10/11 sạch theo [agent_handover_checklist.md](agent_handover_checklist.md).

---

## M5. Khả năng chịu lỗi (Fault Tolerance)

### 1. Kiến trúc chịu lỗi trong Agent
- **Lưu đệm ngoại tuyến (`agent/service/storage.py`):** SQLite chế độ `WAL` (`busy_timeout=5000`) lưu `device_state`, `policy_cache`, `event_queue`, và `applied_commands`.
- **Chống trùng sự kiện (idempotency):** Mỗi lô sự kiện lấy ra bởi `peek_event_batch()` được gắn cố định một `batch_idempotency_key` (UUID v4) trước khi gọi `POST /api/v1/events`; chỉ khi server xác nhận `200 OK` mới gọi `delete_event_batch()`. Nếu mất mạng giữa chừng, lần thử lại giữ nguyên khóa cũ.
- **Chống thực thi trùng lệnh:** Mọi lệnh khẩn (`lock_now`, `unlock`, `add_time`, `wipe_cache`) được lưu `command_id` trong bảng `applied_commands`; nhận lại qua heartbeat hoặc WebSocket sẽ bỏ qua và gửi lại `ack`.
- **Kết nối dự phòng kép (`ws_client.py` + `service.py`):**
  - WebSocket (`WSS /api/v1/ws/agent`) có `ping_interval=20s`, `ping_timeout=20s`, tự nối lại theo backoff mũ `1s → 2s → 4s → ... → tối đa 30s`.
  - Khi WebSocket gián đoạn, vòng lặp heartbeat HTTP (`POST /api/v1/heartbeat`) mỗi **60 giây** vẫn kiểm tra `latest_policy_version` và kéo `pending_commands`.
- **Phục hồi tiến trình Service (`agent/install_service.ps1`):** Cấu hình Windows Service Control Manager (SCM) Recovery Options tự khởi động lại `OpenGuardKidsAgent` sau **5 giây** (`sc.exe failure OpenGuardKidsAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000`).
- **Tự dừng an toàn khi thiếu Tray (NT1/F5):** Nếu không nhận `tray_alive` quá **30 giây** (`TRAY_ALIVE_TIMEOUT_SEC = 30`), Service tự dừng để không hoạt động ẩn.

### 2. Chính sách ngoại tuyến 7 ngày (lý do lựa chọn)
Agent chọn mô hình **fail-open có kiểm soát sau 7 ngày** (`offline_max_days = 7` mặc định, đối chiếu `last_sync_at` trong `storage.py`):
- **Trong ≤ 7 ngày mất đồng bộ:** tiếp tục áp chính sách đã xác thực HMAC gần nhất, tiếp tục đếm quota và đệm sự kiện cục bộ (chống tình huống trẻ rút dây mạng để né giới hạn).
- **Sau > 7 ngày mất đồng bộ (`is_offline_expired() == True`):** chuyển sang trạng thái `offline_expired`, ngừng khóa máy, nới lỏng bộ lọc DNS (`_relax_dns_policy()`) và hiển thị cảnh báo đỏ rõ ràng trên cửa sổ trạng thái của Tray UI.
- **Lý do chọn 7 ngày:** cân bằng giữa (a) chống vượt rào ngắn hạn (rút mạng vài giờ/cuối tuần không tắt được luật) và (b) tránh khóa máy vĩnh viễn/fail-closed gây bất tiện nếu gia đình đi xa hoặc máy chủ lab ngừng hoạt động dài ngày (đảm bảo quyền học tập và an toàn NT6). Khi có mạng lại, Agent chỉ áp luật trở lại sau khi xác thực thành công `last_sync_at` / chính sách mới nhất qua `HMAC-SHA256`.

### 3. Bảng kịch bản kiểm thử và đo thời gian phục hồi (M5)

| Kịch bản | Thao tác tái lập | Hành vi mong đợi | Hành vi thực tế | Thời gian phục hồi |
| --- | --- | --- | --- | --- |
| **1. Mất mạng tạm thời** | Ngắt card mạng máy trẻ (hoặc bật Firewall chặn cổng 8443) 3 phút → mở app/web bị chặn → bật lại mạng | Quota vẫn đếm; DNS/App vẫn chặn theo `policy_cache`; sự kiện tích tụ trong `event_queue`; bật mạng lại `WsClient` tự nối lại (≤ 30s) và đồng bộ bù theo lô không trùng (`idempotency_key`) | `<điền kết quả>` | `<điền giây>` |
| **2. Máy chủ ngừng hoạt động** | Dừng tiến trình Uvicorn/OGK-Server trong 3 phút → tiếp tục thao tác trên máy trẻ → khởi động lại Server | Service không crash, tiếp tục áp luật cục bộ; heartbeat ghi warning và retry mỗi 60s; WSS backoff tối đa 30s; khi server lên lại tự đồng bộ và nhận `pending_commands` | `<điền kết quả>` | `<điền giây>` |
| **3. Agent bị kết thúc cưỡng bức** | Từ PowerShell Admin: lấy PID service (`sc.exe queryex OpenGuardKidsAgent`) → `taskkill /F /PID <pid>` | SCM tự khởi động lại `OpenGuardKidsAgent` sau ~5 giây (theo `restart/5000`); Tray tự nối lại Named Pipe ở chu kỳ `tray_alive` kế tiếp (≤ 10s); dữ liệu SQLite (`quota_used_sec`, `policy_cache`, `event_queue`) được bảo toàn | `<điền kết quả>` | `<điền giây>` |

**Lệnh tái lập nhanh cho kịch bản 3 (PowerShell Admin):**
```powershell
sc.exe queryex OpenGuardKidsAgent
taskkill /F /PID <PID>
Start-Sleep -Seconds 8
Get-Service OpenGuardKidsAgent
```

**Bằng chứng unit test hiện có:**
- `tests/unit/test_agent_milestone2.py::test_m2_runner_stops_enforcing_after_7_days_offline_and_reports_status`
- `tests/unit/test_agent_milestone3.py::test_m3_commands_idempotency_lock_unlock_and_wipe_cache`
- `tests/unit/test_agent_milestone3.py::test_m3_dns_on_event_enqueues_7_fields_and_relaxes_after_7_days_offline`
- `tests/unit/test_agent_storage.py::test_event_queue_7_fields_batch_and_wipe`
- `tests/integration/test_agent_server_e2e.py::test_e2e_4_offline_event_sync_idempotency_and_child_requests`
- `tests/integration/test_agent_server_e2e.py::test_e2e_5_offline_data_wipe_no_resurrection`

---

## M6. Đồng bộ thời gian & chống chỉnh đồng hồ hệ thống

### 1. Cơ chế bảo vệ trong `agent/service/time_tracker.py`
1. **Đếm thời gian bằng đồng hồ đơn điệu (`time.monotonic()`):**
   - Mỗi chu kỳ `tick()`, thời lượng sử dụng thực được cộng bằng hiệu `now_mono - _last_mono` (chỉ cộng khi không khóa màn hình `WTS_SESSION_LOCK` và thời gian rảnh chuột/phím `< idle_timeout_sec`, mặc định 300s).
   - `time.monotonic()` không bị ảnh hưởng khi người dùng chỉnh giờ hệ thống (NTP hoặc chỉnh tay trong Settings).
2. **Đồng hồ tin cậy neo theo máy chủ (`trusted_utc_now()`):**
   - Mỗi nhịp tim 60 giây (`POST /api/v1/heartbeat`), server trả `server_time` (ISO-8601 UTC).
   - `sync_server_time()` lưu cặp mốc `(_trusted_utc, _trusted_mono)` để tính ngày logic (`YYYY-MM-DD`) và kiểm tra khung giờ `schedule_7x48` bằng `trusted_utc + (monotonic_now - trusted_mono)` — lùi ngày hệ thống về hôm qua **không** làm reset `quota_used_sec` hay đổi ngày trong lịch 7×48.
3. **Ngưỡng cảnh báo lệch giờ (`CLOCK_DRIFT_WARN_SEC = 120` giây):**
   - Ở cả `sync_server_time()` (mỗi 60s) và `_check_wall_clock_tamper()` (mỗi chu kỳ `tick()`), Agent kiểm tra:
     - `|wall_utc - trusted_utc| > 120s` (lệch tuyệt đối so với giờ tin cậy), hoặc
     - `|(wall_utc - last_wall) - dt_mono| > 120s` (nhảy giờ đột ngột giữa hai chu kỳ).
   - Khi vượt ngưỡng: chốt cờ `clock_tamper_detected = True`, ghi cảnh báo log và gửi lên server trong trường `clock_tamper_detected` của `POST /heartbeat` (server ghi vào `audit_logs`), đồng thời hiển thị cảnh báo trong cửa sổ trạng thái trên Tray UI. Cờ chốt `_tamper_latched` chỉ được xóa sau khi heartbeat gửi thành công (`mark_tamper_reported()`).

### 2. Kịch bản thử nghiệm lùi đồng hồ Windows 3 giờ

**Cách thực hiện trên máy ảo Windows (tắt đồng bộ giờ tự động trước khi test):**
1. Ghi lại `Thời gian còn lại` trên Tray UI (ví dụ `85 phút`) và xác nhận `clock_tamper_detected = False`.
2. Trên PowerShell Admin (mô phỏng quyền bị lộ để chỉnh giờ):
   ```powershell
   Set-TimeZone -Id "SE Asia Standard Time"
   Set-Date -Date (Get-Date).AddHours(-3)
   ```
3. Đợi 1–2 chu kỳ `tick()` / heartbeat (≤ 60 giây), kiểm tra lại:
   - Thời gian còn lại trên Tray UI.
   - Cảnh báo `"Phát hiện đồng hồ hệ thống bị thay đổi bất thường."` trong cửa sổ trạng thái Tray.
   - Bản ghi `clock_tamper_detected` trong `audit_logs` phía server (hoặc log console của Agent).
4. Khôi phục giờ chuẩn:
   ```powershell
   w32tm /resync /force
   ```

### 3. Bảng ghi kết quả thực nghiệm (M6)

| Hạng mục đo | Giá trị mong đợi | Kết quả thực tế |
| --- | --- | --- |
| Độ lệch đồng hồ trước khi chỉnh | `≤ 120s` (`clock_tamper_detected = False`) | `<điền kết quả>` |
| Thời gian còn lại trước khi lùi 3 giờ | Ví dụ `X phút` | `<điền kết quả>` |
| Thời gian còn lại sau khi lùi 3 giờ | **Không tăng** (vẫn ≤ `X phút`) | `<điền kết quả>` |
| Thời gian phát hiện & cảnh báo lệch giờ | Phát hiện ngay ở `tick()` kế tiếp; báo server ở heartbeat ≤ 60s | `<điền kết quả>` |
| Sai số đếm quota (đối chiếu đồng hồ bấm tay) | `≤ ±30 giây / giờ` | `<điền kết quả>` |
| Ghi nhận audit phía server | Có bản ghi `action = "clock_tamper_detected"` trong `audit_logs` | `<điền kết quả>` |

**Bằng chứng unit test hiện có:**
- `tests/unit/test_agent_milestone2.py::test_m2_clock_rewind_3_hours_does_not_increase_quota`
- `tests/unit/test_agent_milestone2.py::test_m2_app_blocker_name_match_cooldown_and_runner_reports_tamper`
- `tests/unit/test_agent_milestone2.py::test_m2_quota_3_minutes_and_idle_lock_skip`
