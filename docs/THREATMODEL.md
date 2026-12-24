# Mô hình Mối đe dọa (STRIDE) & Checklist OWASP ASVS — OpenGuard Kids (`THREATMODEL.md`)

Tài liệu phân tích các mối đe dọa bảo mật mạng và ứng dụng cho hệ thống **OpenGuard Kids** theo phương pháp **STRIDE** (12 kịch bản, bao gồm kịch bản **stalkerware**, đáp ứng yêu cầu ≥ 8 mục) và đối chiếu **Checklist OWASP ASVS** theo mục **F5** của đề bài.

---

## 0. Phạm vi Sử dụng Hợp pháp & Chống Lạm dụng (Anti-Stalkerware)

- **Phạm vi sử dụng hợp pháp:** OpenGuard Kids được thiết kế **duy nhất** cho cha mẹ hoặc người giám hộ hợp pháp quản lý thời gian sử dụng, ứng dụng và truy cập web trên máy tính Windows của **trẻ vị thành niên (dưới 18 tuổi)** trong gia đình hoặc môi trường phòng máy học tập có thông báo công khai.
- **Hành vi bị nghiêm cấm (Stalkerware):** **NGHIÊM CẤM** cài đặt lén lút hoặc sử dụng hệ thống để theo dõi vợ/chồng, bạn đời, nhân viên, hoặc bất kỳ người trưởng thành nào mà không có sự đồng thuận minh bạch.
- **Cơ chế kỹ thuật chống biến tướng thành stalkerware được tích hợp sẵn:**
  1. **Không chạy ẩn (Anti-stealth):** Biểu tượng System Tray và thông báo khởi động luôn hiện rõ; Windows Service có cơ chế watchdog bắt buộc tín hiệu `tray_alive` và **tự dừng hoàn toàn** nếu Tray bị ẩn hoặc tắt (`tray_timeout`).
  2. **Bắt buộc đồng ý minh bạch (NĐ 13/2023):** Không thể tạo mã ghép thiết bị nếu phụ huynh chưa xác nhận `consent_accepted = true`; lý do chặn và người đặt luật luôn hiện rõ cho trẻ (NT4).
  3. **Tối thiểu hóa dữ liệu tuyệt đối (NT2):** API `/events` khóa cứng 7 trường metadata (`extra="forbid"`), chặn URL đầy đủ; hệ thống không có bất kỳ tính năng chụp màn hình, keylogger, đọc tin nhắn, ghi âm hay quay webcam nào.
  4. **Minh bạch hai chiều (NT5):** Trẻ có tài khoản `child-view` xem cùng một bảng báo cáo và toàn bộ `audit_logs` giống hệt phụ huynh.
  5. **Giới hạn ngoại tuyến 7 ngày & Quyền xóa dữ liệu:** Mất đồng bộ quá 7 ngày sẽ tự nới lỏng luật; tự xóa sau 90 ngày và cho phép xóa toàn bộ dữ liệu trên cả server lẫn cache cục bộ.

---

## 1. Kiến trúc & Ranh giới Tin cậy (Trust Boundaries)

```text
[TB-1: Trình duyệt Phụ huynh / Trẻ (Mobile/Desktop)]
        │  HTTPS (TLS 1.2+), Cookie HttpOnly + SameSite=Lax + X-CSRF-Token
        ▼
[TB-2: Máy chủ FastAPI + SQLite LAN/Lab (Người 2)]
        │  HTTPS/WSS (TLS 1.2+ + Cert Pinning SHA-256), Bearer JWT (15m) + HMAC-SHA256
        ▼
[TB-3: Windows Service LocalSystem + SQLite DPAPI/ACL (Người 1)]
        ├──► [Nội bộ tiến trình] DNS Proxy 127.0.0.1:53 (Người 3)
        └──► [TB-4: Named Pipe \\.\pipe\OpenGuardKidsAgent] Tray UI (User Session)
```

### Tài sản cần bảo vệ (Assets)
- **A1:** Mật khẩu người dùng (`parent`, `child-view`, `admin`) và phiên web (`session_id`, `csrf_token`).
- **A2:** Mã ghép thiết bị 8 ký tự (`enroll_code`), `access_token` (JWT 15 phút), `refresh_token`.
- **A3:** Khóa bí mật ký chính sách `hmac_secret` (lưu trên cả Server và Agent).
- **A4:** Nội dung chính sách (`quota`, `schedule_7x48`, `apps`, `dns`) và tính toàn vẹn phiên bản `policy_version`.
- **A5:** Nhật ký sự kiện hoạt động của trẻ (`events`), yêu cầu (`child_requests`) và nhật ký kiểm toán (`audit_logs`).

---

## 2. Phân tích Mối đe dọa STRIDE (12 mục)

| ID | Nhóm STRIDE | Kịch bản tấn công & Rủi ro | Biện pháp giảm thiểu đã cài đặt | Dẫn chứng code & test |
|---|---|---|---|---|
| **S1** | **Spoofing** (Giả mạo) | Kẻ tấn công trong cùng mạng LAN/Wi-Fi giả mạo máy chủ (ARP spoofing / MITM) để đánh cắp Bearer token hoặc gửi chính sách giả cho Windows Agent. | Bắt buộc **HTTPS/WSS với TLS 1.2+** (`server/run_tls.py`) và **Certificate Pinning SHA-256** trên cả REST (`ApiClient`) lẫn WebSocket (`WsClient`). Sai fingerprint thì ngắt ngay trước khi gửi bất kỳ byte HTTP nào. | `server/tls_gen.py`, `agent/service/api_client.py`, `agent/service/ws_client.py`, `test_m1_rejects_wrong_cert_pin` |
| **S2** | **Spoofing** (Giả mạo) | Trẻ hoặc kẻ xấu thử dò mật khẩu tài khoản phụ huynh bằng brute-force hoặc thử nhiều tài khoản từ cùng một địa chỉ IP (password spraying). | Mật khẩu bắt buộc **tối thiểu 10 ký tự** (`min_password_length=10`) và băm **Argon2id** (`server/security.py`). Khóa tài khoản **15 phút sau 5 lần sai** VÀ áp dụng **giới hạn tần suất theo IP** (`login_ip_limiter`: khóa IP 15 phút sau 10 lần sai, trả `429 rate_limited` + header `Retry-After`) kèm ghi `audit_logs`. | `server/rate_limit.py`, `server/routers/auth.py`, `dashboard/router.py`, `dashboard/child_router.py`, `test_password_min_length_and_ip_rate_limit` |
| **S3** | **Spoofing** (Giả mạo) | Kẻ xấu lấy lại mã ghép 8 ký tự cũ để gắn thêm thiết bị giả, hoặc tiếp tục dùng token của thiết bị đã bị phụ huynh gỡ bỏ. | Mã ghép chỉ dùng **1 lần** (`409 enroll_code_used`), hết hạn sau **10 phút** (`400 enroll_code_expired`). `access_token` chỉ sống **15 phút**, `refresh_token` xoay vòng mỗi lần cấp mới (token cũ vô hiệu). Thu hồi máy lập tức ngắt WebSocket (`4401`) và trả `401 device_revoked` trên mọi API. | `server/routers/enroll.py`, `server/deps.py`, `test_enroll_token_refresh_expired_and_revoke_match_agent_contract` |
| **T1** | **Tampering** (Sửa đổi dữ liệu) | Kẻ tấn công sửa gói tin chính sách trên đường truyền (vd nâng quota từ 60p thành 999p), sửa file `agent.db` cục bộ hoặc phát lại bản chính sách cũ (downgrade attack). | Server ký `HMAC-SHA256` trên `canonical_json(policy)` bằng `hmac_secret` riêng từng thiết bị. Agent xác thực chữ ký và từ chối mọi chính sách có `policy_version < local_version`. Thư mục dữ liệu Agent khóa ACL chỉ cho `SYSTEM` & `Administrators`. | `server/routers/policy.py`, `server/security.py`, `agent/service/storage.py`, `test_m1_rejects_tampered_policy_hmac` |
| **T2** | **Tampering** (Sửa đổi dữ liệu) | Trẻ chỉnh lùi đồng hồ hệ thống Windows (vd lùi 3 giờ) để làm tăng quota hoặc né khung giờ lịch `7×48`. | Agent đếm thời gian sử dụng bằng **đồng hồ đơn điệu** (`time.monotonic()`), đối chiếu `server_time` mỗi 60 giây qua `POST /api/v1/heartbeat` và ghi nhận `clock_tamper_detected` vào `audit_logs` trên server. | `agent/service/time_tracker.py`, `server/routers/agent_sync.py`, `test_agent_milestone2.py` |
| **T3** | **Tampering** (Sửa đổi dữ liệu) | Phụ huynh đang đăng nhập Dashboard thì lỡ mở một trang web độc hại gửi request ẩn (CSRF) để sửa luật, gửi lệnh mở khóa hoặc xóa dữ liệu trẻ. | Cookie phiên đặt `HttpOnly`, `SameSite=Lax`, `Secure` (HTTPS). Mọi thao tác thay đổi trạng thái (`POST`/`PUT`/`DELETE`) trên cả REST API và Dashboard đều bắt buộc kiểm tra `X-CSRF-Token` (so sánh hằng thời gian `secrets.compare_digest`) khớp với phiên lưu trong DB. | `server/deps.py`, `dashboard/router.py`, `dashboard/static/htmx-client.js`, `test_dashboard_auth_static_csrf_and_idor` |
| **R1** | **Repudiation** (Chối bỏ hành vi) | Phụ huynh hoặc quản trị viên sửa luật, phát lệnh khẩn, duyệt yêu cầu hoặc xóa dữ liệu trẻ nhưng không có bằng chứng đối chiếu khi xảy ra tranh chấp/nhầm lẫn. | Mọi hành động nhạy cảm đều ghi vào bảng `audit_logs` gồm: `actor_username`, `actor_role`, `action`, `created_at` (UTC), `ip_address`, `old_value_json`, `new_value_json`. Cả phụ huynh và trẻ đều xem được (`GET /api/v1/children/{id}/audit-logs`). | `server/audit.py`, `server/routers/reports.py`, `test_shared_report_and_audit_logs_identical_for_parent_and_child` |
| **I1** | **Information Disclosure** (Lộ lọt dữ liệu) | Phụ huynh A thay đổi tham số `child_id` hoặc `device_id` (tấn công IDOR) để xem báo cáo, sửa luật hoặc thu hồi máy của con phụ huynh B; hoặc `child1` đọc báo cáo của `child2`. | Kiểm tra quyền sở hữu được ép trực tiếp **tại tầng truy vấn SQL** (`WHERE id = :child_id AND parent_id = :user_id` hoặc `child_user_id = :user_id`). Truy cập ngoài quyền trả `404 not_found` để không lộ sự tồn tại của tài nguyên. | `server/deps.py` (`get_authorized_child`, `get_authorized_device`), `test_cross_parent_and_child_view_isolation` |
| **I2** | **Information Disclosure** (Lộ lọt dữ liệu) | Lộ tệp cơ sở dữ liệu `server.db` / `agent.db` dẫn đến lộ `hmac_secret`, hoặc Agent gửi dữ liệu quá mức (URL đầy đủ, tiêu đề cửa sổ), hoặc dữ liệu đã xóa bị phục hồi lại từ máy offline. | Trên server: `hmac_secret` mã hóa **AES-256-GCM** (`hmac_secret_enc`), `refresh_token` lưu băm SHA-256. Trên Agent: mã hóa **Windows DPAPI**. Lược đồ `/events` khóa cứng 7 trường (`extra="forbid"`, chặn URL đầy đủ). Tự xóa sau 90 ngày; xóa toàn bộ đặt `data_wiped_at` chặn lô cũ hồi sinh và phát lệnh `wipe_cache`. | `server/security.py`, `server/routers/events.py`, `server/routers/data_retention.py`, `test_retention_90_days_and_offline_data_wipe_no_resurrection` |
| **D1** | **Denial of Service** (Từ chối dịch vụ / Lỗi logic) | Lệnh `add_time` gửi trùng (qua WS và Heartbeat) cộng giờ nhiều lần; gửi trùng lô sự kiện làm phình DB; hoặc mất mạng kéo dài khiến máy trẻ bị khóa vĩnh viễn. | Mỗi lệnh có `command_id` duy nhất (Agent lưu `applied_commands`, Server xử lý `ack` idempotent). Mỗi lô sự kiện có `idempotency_key` (Server lưu `event_batches`, giới hạn ≤ 1000 sự kiện/lô). Ngoại tuyến quá 7 ngày Agent tự nới lỏng luật an toàn. | `server/routers/agent_sync.py`, `server/routers/events.py`, `agent/service/storage.py`, `test_events_7_field_nt2_validation_and_idempotency` |
| **E1** | **Elevation of Privilege** (Leo thang đặc quyền) | Tài khoản `child-view` gọi trực tiếp API của phụ huynh (tạo mã ghép, sửa luật, thu hồi máy, vào Dashboard). | Áp dụng RBAC (`require_roles`) kiểm tra vai trò trên mọi endpoint REST & Dashboard (`403 forbidden`), chỉ cho phép `child-view` đọc báo cáo và `audit_logs` của chính mình. | `server/deps.py`, `dashboard/router.py`, `test_cross_parent_and_child_view_isolation` |
| **E2** | **Elevation of Privilege / Abuse** (**Stalkerware** — Lạm dụng theo dõi người lớn) | Sản phẩm bị kẻ xấu lạm dụng cài lên máy tính của người trưởng thành (vợ/chồng, nhân viên) để theo dõi lén trái phép thay vì quản lý trẻ vị thành niên đúng phạm vi hợp pháp. | Ngăn chặn từ thiết kế: (1) Watchdog bắt buộc hiển thị biểu tượng Tray — Service tự dừng ngay nếu không có tín hiệu `tray_alive` (`tray_timeout`); (2) Bắt buộc đồng ý minh bạch NĐ 13/2023 khi ghép máy và hiển thị lý do/người đặt luật khi chặn; (3) Khóa cứng 7 trường siêu dữ liệu (không chụp màn hình, không keylogger, không nội dung tin nhắn/URL đầy đủ); (4) Minh bạch hai chiều cho người bị quản lý xem toàn bộ báo cáo và `audit_logs`; (5) Tự nới lỏng sau 7 ngày ngoại tuyến và tự xóa dữ liệu sau 90 ngày. | `docs/PRIVACY.md`, `agent/service/service.py`, `server/routers/events.py`, `server/routers/reports.py`, `test_m1_service_stops_when_tray_missing` |

---

## 3. Checklist OWASP ASVS (Đáp ứng mục F5)

| Nhóm ASVS | Mã / Yêu cầu kiểm tra | Trạng thái | Cách cài đặt trong OpenGuard Kids |
|---|---|---|---|
| **V2 — Authentication** | **V2.1.1** Chính sách độ dài mật khẩu tối thiểu | **Đạt** | Bắt buộc mật khẩu tối thiểu **10 ký tự** (`min_password_length=10`) tại tầng Pydantic, Dashboard và toàn bộ tài khoản mẫu `seed.py`. |
| **V2 — Authentication** | **V2.2.1** Chống brute-force theo tài khoản và theo IP | **Đạt** | Khóa tài khoản 15 phút sau 5 lần sai + giới hạn tần suất theo IP (`login_ip_limiter`: 10 lần sai/15 phút, trả `429 rate_limited` + `Retry-After`) trên cả API và Dashboard. |
| **V2 — Authentication** | **V2.4.1** Lưu trữ mật khẩu bằng thuật toán băm thích ứng mạnh | **Đạt** | Dùng **Argon2id** (`argon2-cffi`), không lưu mật khẩu dạng thô ở bất kỳ đâu. |
| **V3 — Session Management** | **V3.2.1** Sinh mã phiên ngẫu nhiên đủ độ entropy | **Đạt** | `secrets.token_urlsafe(32)` (256-bit entropy) cho cả `session_id` và `csrf_token`. |
| **V3 — Session Management** | **V3.3.1 / V3.3.2** Hủy phiên ngay khi đăng xuất & giới hạn thời gian sống tuyệt đối | **Đạt** | Phiên lưu trong bảng `sessions` có `expires_at = +12 giờ`; đăng xuất xóa bản ghi ngay lập tức nên cookie cũ vô hiệu tức thì. |
| **V3 — Session Management** | **V3.4.1–V3.4.3** Cờ bảo mật Cookie (`HttpOnly`, `SameSite`, `Secure`) | **Đạt** | Đặt `httponly=True`, `samesite="lax"`, `secure=True` khi chạy qua HTTPS (`run_tls.py`). |
| **V4 — Access Control** | **V4.1.3 / V4.2.1** Nguyên tắc đặc quyền tối thiểu & chống IDOR ở tầng truy vấn | **Đạt** | 3 vai trò `parent`, `child-view`, `admin`; lọc `parent_id`/`child_user_id` ngay trong câu truy vấn SQL (`server/deps.py`). |
| **V4 — Access Control** | **V4.2.2** Chống CSRF cho mọi thao tác thay đổi dữ liệu | **Đạt** | Kiểm tra `X-CSRF-Token` bằng `secrets.compare_digest` trên mọi `POST`/`PUT`/`PATCH`/`DELETE` dùng cookie phiên. |
| **V5 — Input Validation** | **V5.1.1 / V5.1.3** Kiểm tra lược đồ đầu vào nghiêm ngặt (whitelist) | **Đạt** | Dùng Pydantic v2 kiểm tra kiểu, giới hạn biên (`schedule_7x48`, `minutes`), khóa `extra="forbid"` và chặn URL đầy đủ trên `/events`. |
| **V6 — Cryptography** | **V6.2.1 / V6.2.5** Mã hóa có xác thực (AEAD) cho dữ liệu nhạy cảm lưu trữ | **Đạt** | Mã hóa `hmac_secret` bằng **AES-256-GCM** (nonce ngẫu nhiên 96-bit) trên server và **Windows DPAPI** trên Agent. |
| **V7 — Logging & Audit** | **V7.1.1 / V7.2.1** Ghi nhật ký kiểm toán hành động nhạy cảm, không ghi mật khẩu/token | **Đạt** | Bảng `audit_logs` ghi rõ actor, role, timestamp, IP, old/new values; không log mật khẩu hay token bí mật. |
| **V8 — Data Protection** | **V8.3.4** Tối thiểu hóa dữ liệu & quyền xóa dữ liệu | **Đạt** | Giới hạn 7 trường siêu dữ liệu F3/NT2, tự động dọn sau 90 ngày, hỗ trợ xóa toàn bộ + lệnh `wipe_cache` chống hồi sinh offline. |
| **V9 — Communications** | **V9.1.1 / V9.1.2** Mã hóa kênh truyền bằng TLS 1.2+ | **Đạt** | Hỗ trợ HTTPS/WSS với `ssl.TLSVersion.TLSv1_2` tối thiểu (`server/run_tls.py`) + SHA-256 Certificate Pinning trên Agent. |

---

## 4. Hạn chế đã biết & Khuyến nghị triển khai thực tế
- **Khóa cấu hình `.env`:** Trong môi trường demo lab, `server/config.py` có giá trị mặc định để chạy nhanh; khi triển khai thực tế bắt buộc đặt biến môi trường `JWT_SECRET_KEY` và `DATA_ENCRYPTION_KEY` ngẫu nhiên ≥ 32 byte trong file `.env` (đã nằm trong `.gitignore`).
- **Chứng chỉ tự ký trong LAN:** Môi trường lab dùng chứng chỉ tự ký (`server/tls_gen.py`) kết hợp Certificate Pinning trên Agent; nếu triển khai Internet thực tế nên dùng chứng chỉ CA hợp lệ (Let's Encrypt) phía sau reverse proxy.
- **Đường vòng cấp mạng/OS:** Các kỹ thuật vượt lọc DNS (DoH, VPN, đổi DNS tĩnh) và giới hạn của mô hình người dùng không có quyền Administrator được phân tích chi tiết trong phụ lục **M2–M3** của báo cáo nhóm.
