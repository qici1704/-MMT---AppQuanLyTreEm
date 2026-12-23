# Chính sách Quyền riêng tư & Minh bạch Dữ liệu — OpenGuard Kids (`PRIVACY.md`)

Tài liệu này mô tả nguyên tắc thu thập, sử dụng, lưu trữ, bảo vệ và xóa dữ liệu của hệ thống **OpenGuard Kids** (đồ án môn Mạng máy tính), tuân thủ nguyên tắc minh bạch và bảo vệ dữ liệu cá nhân trẻ em theo **Nghị định 13/2023/NĐ-CP** và các yêu cầu **NT1–NT6, F3, F5**.

---

## Phần 1 — Dành cho Phụ huynh & Giảng viên

### 1. Nguyên tắc minh bạch & không giám sát lén (NT1, F5)
- Ứng dụng **không hoạt động ẩn**. Khi Windows Agent chạy trên máy tính của trẻ, biểu tượng ở khay hệ thống (System Tray) và thông báo khởi động luôn hiển thị rõ ràng.
- Nếu tiến trình Tray không thể khởi chạy hoặc không gửi tín hiệu `tray_alive` trong khoảng thời gian quy định, Windows Service sẽ **tự động dừng áp luật** để tránh tình trạng giám sát ngầm.
- Mọi hành động chặn ứng dụng hoặc chặn website đều hiển thị rõ **lý do chặn** và **người đặt luật** cho trẻ (NT4).

### 2. Sự đồng ý của phụ huynh (Consent — NĐ 13/2023/NĐ-CP)
- Trước khi sinh mã ghép thiết bị 8 ký tự (`POST /api/v1/children/{child_id}/enroll-codes` hoặc trên Dashboard phụ huynh), phụ huynh bắt buộc đánh dấu xác nhận `consent_accepted = true`.
- Máy chủ ghi nhận mốc thời gian đồng ý (`consent_recorded_at`), ghi chú đồng ý (`consent_note`) vào bảng `enroll_codes` / `devices` và lưu vết trong bảng `audit_logs`.

### 3. Nguyên tắc tối thiểu hóa dữ liệu (Data Minimization — NT2, F3)
Hệ thống **chỉ thu thập siêu dữ liệu tối thiểu** theo đúng lược đồ cố định gồm **7 trường** cho mỗi sự kiện (`POST /api/v1/events`, cấu hình `extra="forbid"` tại tầng xác thực Pydantic):

| Trường | Kiểu | Mô tả |
|---|---|---|
| `ts` | ISO-8601 UTC | Thời điểm xảy ra sự kiện |
| `device_id` | Chuỗi | Định danh thiết bị Windows đã ghép |
| `child_id` | Chuỗi | Định danh hồ sơ trẻ |
| `type` | Enum cố định | Một trong 9 loại: `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted` |
| `subject` | Chuỗi | Tên tiến trình (vd `notepad.exe`) hoặc **tên miền cấp hai** (vd `example.com`) |
| `duration_sec` | Số nguyên | Thời lượng sử dụng tính bằng giây (`>= 0`) |
| `policy_id` | Chuỗi | Mã chính sách đang áp dụng |

**Cam kết KHÔNG thu thập:**
- **KHÔNG** chụp ảnh màn hình hoặc quay video màn hình.
- **KHÔNG** ghi lại phím gõ (keylogger), nội dung tin nhắn, email hay bài làm của trẻ.
- **KHÔNG** truy cập webcam hay micro.
- **KHÔNG** thu thập tiêu đề cửa sổ (window title), đường dẫn URL đầy đủ, tham số truy vấn (`?q=...`), cookie hay nội dung trang web. Máy chủ tự động từ chối (`400 invalid_payload`) nếu phát hiện trường lạ hoặc chuỗi URL chứa `://`, `/`, `?`, `&` trong sự kiện tên miền.

### 4. Quyền tiếp cận dữ liệu chung & Lịch sử thay đổi (NT5, F3–F4)
- Phụ huynh (`parent`) và trẻ (`child-view`) dùng chung một API báo cáo (`GET /api/v1/reports/children/{child_id}`) để đảm bảo số liệu khớp 100%, không tạo sự bất đối xứng thông tin.
- Cả phụ huynh và trẻ đều có quyền xem lịch sử thay đổi luật (`GET /api/v1/children/{child_id}/audit-logs`), bao gồm: ai sửa, vai trò, thời điểm UTC, địa chỉ IP và giá trị cũ/mới.
- Trẻ chỉ xem được dữ liệu của chính hồ sơ mình; phụ huynh chỉ truy cập được hồ sơ con thuộc tài khoản của mình (lọc trực tiếp ở tầng truy vấn SQL).

### 5. Thời hạn lưu trữ & Quyền xóa toàn bộ dữ liệu (F3, F5)
- **Tự động dọn dẹp sau 90 ngày:** Máy chủ tự động xóa mọi bản ghi sự kiện và khóa chống trùng có thời gian cũ hơn **90 ngày** (`purge_expired_data()` chạy tự động khi khởi động server và hỗ trợ kích hoạt bởi `admin`).
- **Xóa toàn bộ theo yêu cầu phụ huynh:** Phụ huynh có thể bấm nút **Xóa toàn bộ dữ liệu** trên Dashboard (hoặc gọi `DELETE /api/v1/children/{child_id}/data`):
  1. Xóa ngay toàn bộ sự kiện (`events`), lô chống trùng (`event_batches`) và yêu cầu (`child_requests`) của trẻ trên máy chủ.
  2. Ghi nhận mốc thời gian `data_wiped_at` cho hồ sơ trẻ.
  3. Phát lệnh `wipe_cache` xuống toàn bộ thiết bị Windows của trẻ (đẩy tức thì qua WebSocket nếu online, hoặc xếp hàng chờ Heartbeat nếu thiết bị đang offline).
  4. **Chống hồi sinh dữ liệu cũ:** Khi thiết bị đang offline kết nối lại và cố gửi lô sự kiện cũ có `ts <= data_wiped_at`, máy chủ tự động bỏ qua các sự kiện đó và yêu cầu Agent xóa sạch `event_queue` cục bộ rồi gửi xác nhận (`ACK`). Trạng thái xác nhận hiển thị trực tiếp trên Dashboard (`GET /api/v1/children/{child_id}/data-deletion-status`).

### 6. Biện pháp bảo vệ dữ liệu & Chính sách ngoại tuyến 7 ngày (4.3, F5)
- **Trên đường truyền:** Bắt buộc HTTPS/WSS với **TLS 1.2+** và ghim chứng chỉ (SHA-256 Certificate Pinning) trên Agent.
- **Lưu trữ trên máy chủ:** Mật khẩu băm bằng **Argon2id**; khóa bí mật ký chính sách (`hmac_secret`) được mã hóa bằng **AES-256-GCM** trước khi lưu vào SQLite; `refresh_token` chỉ lưu giá trị băm SHA-256.
- **Lưu trữ trên máy trẻ:** Token và `hmac_secret` được mã hóa bằng **Windows DPAPI** (`LocalMachine`) trong thư mục `C:\ProgramData\OpenGuardKids` chỉ cấp quyền ghi cho `SYSTEM` và `Administrators`.
- **Ngoại tuyến tối đa 7 ngày (`offline_max_days = 7`):** Nếu máy trẻ mất kết nối máy chủ quá 7 ngày, Agent tạm ngừng áp luật hạn chế và thông báo mất đồng bộ (tránh tình trạng trẻ bị khóa máy oan khi không có mạng hoặc máy chủ bảo trì dài ngày); khi có mạng lại, Agent chỉ áp luật trở lại sau khi xác thực thành công chữ ký HMAC của chính sách mới nhất.

### 7. Miền thiết yếu miễn chặn & An toàn khi khóa (NT6)
- Các miền thiết yếu về giáo dục và bảo vệ trẻ em (như `111.gov.vn` — Tổng đài Quốc gia bảo vệ trẻ em, `moet.gov.vn`, `edu.vn`) luôn nằm trong `always_allow_domains` có độ ưu tiên cao nhất, không bị chặn bởi bất kỳ nhóm lọc nào.

---

## Phần 2 — Phiên bản dễ hiểu dành cho Trẻ em (6–15 tuổi)

### Ứng dụng OpenGuard Kids làm gì trên máy tính của em?

Chào em! Ba mẹ đã cài **OpenGuard Kids** để giúp em giữ thói quen dùng máy tính điều độ và tránh các trang web không an toàn. Ứng dụng luôn hoạt động **rõ ràng, không giấu giếm**:

1. **Ứng dụng có chạy lén không?**
   - **Không bao giờ!** Em luôn thấy biểu tượng của ứng dụng ở góc dưới màn hình máy tính. Khi mở vào, em sẽ biết ngay mình còn bao nhiêu phút sử dụng.

2. **Ứng dụng ghi lại những gì?**
   - Em đã dùng máy tổng cộng bao nhiêu phút hôm nay.
   - Tên các chương trình em mở (ví dụ: Word, Chrome) và tên miền chính của trang web (ví dụ: `wikipedia.org`).
   - Số lần một trò chơi hoặc trang web bị chặn và lý do tại sao bị chặn.

3. **Ứng dụng KHÔNG BAO GIỜ làm gì?**
   - **Không** chụp ảnh màn hình máy tính của em.
   - **Không** đọc tin nhắn, bài viết hay mật khẩu em gõ trên bàn phím.
   - **Không** bật camera hay thu âm giọng nói của em.
   - **Không** lưu nội dung chi tiết bên trong các trang web em đọc.

4. **Quyền của em trong ứng dụng là gì?**
   - Em có thể mở mục **"Hôm nay em đã dùng gì"** để xem cùng một bảng báo cáo giống hệt như ba mẹ xem.
   - Em có thể xem **lịch sử thay đổi luật** để biết ba mẹ đã đổi giờ chơi hay mở/chặn trang nào vào lúc nào.
   - Khi đang làm bài tập mà sắp hết giờ, em có thể bấm **"Xin thêm giờ"** kèm lời nhắn gửi ba mẹ.
   - Nếu một trang học tập bị chặn nhầm, em có thể bấm **"Em nghĩ trang này bị chặn nhầm"** để nhờ ba mẹ mở lại.

5. **Dữ liệu của em được giữ trong bao lâu?**
   - Dữ liệu cũ hơn **90 ngày** sẽ tự động bị xóa sạch. Ba mẹ cũng có thể xóa toàn bộ lịch sử bất cứ lúc nào nếu muốn.
