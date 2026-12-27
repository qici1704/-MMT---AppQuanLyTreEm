# Báo cáo sử dụng AI trong đồ án (`AI_USAGE.md`)

> Đồ án môn học **Mạng máy tính** — Hệ thống **OpenGuardKids** (thư mục mã nguồn: `agent/`, `server/`, `dashboard/`, `tests/`).

---

## 1. Mục đích & phạm vi sử dụng AI trong đồ án

Trong quá trình thực hiện đồ án, AI được sử dụng như **trợ lý kỹ thuật hỗ trợ học tập và rà soát mã nguồn**, tuyệt đối không thay thế việc hiểu kiến trúc, kiểm chứng logic và chịu trách nhiệm về mã nguồn nộp bài.

Phạm vi sử dụng AI trong đồ án tập trung hoàn toàn vào **5 hoạt động**:

1. **Hỏi đáp kỹ thuật & giải thích kiến thức:** Làm rõ các khái niệm Mạng máy tính, bảo mật và cấu trúc mã nguồn (DPAPI, ACL thư mục, JWT `access_token` vs mã ghép nối `enroll_code`, TLS 1.2+, HTTPS, SHA-256, HMAC-SHA256, lý do tách module `config.py` và `storage.py`).
2. **Lập kế hoạch triển khai:** Sắp xếp thứ tự công việc theo từng mốc (cụ thể là các bước tiếp theo của Mốc 1 sau khi hoàn tất `config.py` và `storage.py`).
3. **Kiểm tra, rà soát (review) mã nguồn & kiểm thử:** Đối chiếu tệp đặc tả API trong workspace và xác minh danh sách 5 lỗi/thiếu sót kỹ thuật trên code thực tế trước khi test và demo.
4. **Vẽ sơ đồ quan hệ module:** Trực quan hóa luồng phụ thuộc trực tiếp và gián tiếp giữa `config.py` và `storage.py` bằng sơ đồ Mermaid.
5. **Debug & khắc phục lỗi (fix bug) kèm kiểm thử:** Hỗ trợ khoanh vùng nguyên nhân gốc, vá 5 lỗi đã xác nhận và bổ sung/chạy lại kiểm thử đơn vị (`pytest`).

---

## 2. Công cụ AI đã sử dụng

- **Môi trường / công cụ:** Google Antigravity.
- **Mô hình AI:** Gemini.
- **Thời gian ghi nhận các phiên minh chứng:** 11/2026 – 12/2026 (khớp với ảnh chụp thực tế tại mục 4).

---

## 3. Chi tiết các hạng mục có hỗ trợ của AI

| Hạng mục | Vai trò của AI | Phần sinh viên tự thực hiện & kiểm chứng |
|---|---|---|
| **Hỏi đáp kỹ thuật (kiến thức nền & bảo mật)** | Giải thích cơ chế mã hóa Windows DPAPI (`_DPAPI_LOCAL_MACHINE = 0x04`, `win32crypt`) kết hợp khóa ACL bằng `icacls`; phân biệt `enroll_code` (8 ký tự, dùng 1 lần, hạn 10 phút) với `access_token` (JWT 15 phút); giải thích vai trò tách `config.py` và `storage.py`; giải thích TLS 1.2+ (`minimum_version = TLSv1_2`), mô hình `HTTP + TLS = HTTPS` (cổng `8443`), hàm băm SHA-256 và chữ ký `HMAC-SHA256`. | Đặt câu hỏi phản biện lại khi chưa rõ (ví dụ phân biệt `enroll_code` với `access_token`, kiểm tra lại mối quan hệ giữa TLS và HTTP); đối chiếu trực tiếp khái niệm với các hàm thực tế trong `agent/service/storage.py` và `agent/service/api_client.py`. |
| **Vẽ sơ đồ kiến trúc module** | Dựng sơ đồ Mermaid `flowchart LR` thể hiện quan hệ giữa `config.py` và `storage.py` (3 hằng số import trực tiếp: `DEFAULT_OFFLINE_MAX_DAYS`, `EVENT_FIELDS`, `VALID_EVENT_TYPES`; `load_config()` truyền `cfg.db_path` gián tiếp qua caller). | Kiểm tra lại câu lệnh import trong `agent/service/storage.py` (dòng 16) và xác nhận `config.py` hoàn toàn độc lập, không import ngược lại `storage.py`. |
| **Lập kế hoạch triển khai (Mốc 1)** | Gợi ý lộ trình 3 bước tiếp theo sau khi xong `config.py` và `storage.py`: (1) viết `api_client.py` (TLS 1.2+, certificate pinning SHA-256, HMAC-SHA256 và xử lý mã lỗi `401`/`429`/`5xx`), (2) dựng khung `ipc_server.py` và `tray_app.py`, (3) hoàn thiện `service.py` kèm cơ chế dừng khi quá `TRAY_ALIVE_TIMEOUT_SEC` (30 giây). | Rà soát đối chiếu các hằng số và hợp đồng giao tiếp trong mã nguồn (`HEARTBEAT_INTERVAL_SEC = 60`, `TRAY_ALIVE_TIMEOUT_SEC = 30`, `TRAY_ALIVE_INTERVAL_SEC = 10.0`), tự quyết định thứ tự thực hiện và kiểm tra sau từng bước. |
| **Kiểm tra, review mã nguồn & đối chiếu lỗi** | Kiểm tra phạm vi tệp đặc tả API trong workspace; rà soát đối chiếu 5 điểm cần cải thiện trên mã nguồn thực tế (`app_start`/`app_stop` cho báo cáo, thiếu khóa luồng trong `storage.py`, re-sync DNS sau >7 ngày offline, thiếu `adult_sim` và sai nhãn `uncategorized` trong `CATEGORY_OPTIONS`, thiếu `event_dedupe_sec=2.0` khi khởi tạo `DnsProxy`). | Chủ động chỉ ra 5 nghi vấn cần rà soát kèm ảnh ngữ cảnh; đọc lại các dòng lỗi thực tế tại `agent/service/service.py`, `agent/service/storage.py`, `agent/service/app_blocker.py`, `agent/tray/tray_app.py` và `dashboard/router.py` để xác nhận từng lỗi là có thật trước khi sửa. |
| **Debug, vá lỗi & kiểm thử đơn vị** | Hỗ trợ xác định điểm cần sửa và kiểm thử hồi quy cho cả 5 lỗi đã xác nhận: thêm `get_foreground_app_name()` và gửi `active_app` qua `tray_alive` để phát `app_start`/`app_stop`; bọc `threading.RLock()` trong `AgentStorage`; thêm cờ `_dns_relaxed_for_offline` buộc `sync_once()` đồng bộ lại DNS sau offline >7 ngày; bổ sung `("adult_sim", "Không phù hợp lứa tuổi")` và đổi nhãn `uncategorized` thành `"Chưa phân loại"`; truyền `event_dedupe_sec=2.0` vào `DnsProxy` trong `_build_dns_proxy()`. | Tự rà soát thay đổi mã nguồn (`9 files changed +425 -116`), kiểm tra các assertion trong `tests/unit/test_dashboard_ui.py` và các test mới trong `tests/unit/test_agent_storage.py` (`test_storage_thread_safety_with_lock`), `tests/unit/test_agent_milestone3.py` (`test_m3_dns_resync_after_offline_recovery_and_dedupe`, `test_m3_tracks_foreground_app_start_and_stop`), xác nhận kết quả `71/71 test PASS` (trong đó riêng `test_agent_milestone3.py` đạt `8/8` sau lần chỉnh cuối). |

---

## 4. Minh chứng hội thoại tiêu biểu

Các ảnh chụp thực tế từ cửa sổ làm việc được lưu trong `./docs/ai-evidence/` theo từng nhóm hội thoại:

### 4.1. Hỏi đáp kỹ thuật & giải thích kiến thức

![Giải thích cơ chế mã hóa DPAPI trong storage.py](./docs/ai-evidence/Chat%20A/1.png)
*Hình 1 — Hỏi đáp về cơ chế mã hóa Windows DPAPI (`_DPAPI_LOCAL_MACHINE`) và khóa quyền thư mục `icacls` trong `storage.py`.*

![Câu hỏi và mở đầu giải thích vai trò config.py và storage.py](./docs/ai-evidence/Chat%20A/2.png)
*Hình 2 — Câu hỏi và phần mở đầu giải thích lý do dự án cần cả `config.py` và `storage.py`.*

![Giải thích chi tiết việc tách riêng config.py và storage.py](./docs/ai-evidence/Chat%20A/3.png)
*Hình 3 — Giải thích chi tiết vai trò của từng tệp và lợi ích khi tách riêng cấu hình với lưu trữ SQLite.*

![Giải thích JWT access_token và cơ chế làm mới](./docs/ai-evidence/Chat%20A/4.png)
*Hình 4 — Hỏi đáp về `access_token`, cách gửi kèm `Authorization: Bearer` và cơ chế refresh khi gặp `401 token_expired`.*

![Phân biệt enroll_code và access_token](./docs/ai-evidence/Chat%20A/5.png)
*Hình 5 — Câu hỏi phản biện giúp phân biệt rõ mã ghép nối `enroll_code` (8 ký tự, 10 phút) với JWT `access_token` (15 phút).*

![Giải thích giao thức TLS 1.2+ trong đồ án](./docs/ai-evidence/Chat%20C/1.png)
*Hình 6 — Hỏi đáp về chuẩn `TLS 1.2+` (`minimum_version = TLSv1_2`), vai trò chống nghe lén và hạ cấp giao thức.*

![Xác nhận mô hình HTTP kết hợp TLS tạo thành HTTPS](./docs/ai-evidence/Chat%20C/2.png)
*Hình 7 — Xác nhận lại cách `HTTP` bọc trong đường hầm `TLS` trên `TCP` để tạo `HTTPS` (dùng cổng `8443` trong đồ án).*

![Giải thích hàm băm SHA-256 và chữ ký HMAC-SHA256](./docs/ai-evidence/Chat%20C/3.png)
*Hình 8 — Hỏi đáp về ứng dụng của SHA-256 (ghim chứng chỉ, nhận diện tệp `.exe`) và chữ ký `HMAC-SHA256` bảo vệ chính sách JSON.*

### 4.2. Vẽ sơ đồ quan hệ module

![Sơ đồ Mermaid liên hệ giữa config.py và storage.py](./docs/ai-evidence/Chat%20A/6.png)
*Hình 9 — Sơ đồ Mermaid `flowchart LR` mô tả luồng import trực tiếp và truyền `cfg.db_path` gián tiếp giữa `config.py` và `storage.py`.*

### 4.3. Lập kế hoạch triển khai

![Kế hoạch 3 bước tiếp theo của Mốc 1](./docs/ai-evidence/Chat%20B/1.png)
*Hình 10 — Kế hoạch 3 bước triển khai Mốc 1 (`api_client.py`, `ipc_server.py`/`tray_app.py`, `service.py`) sau khi hoàn thành `config.py` và `storage.py`.*

### 4.4. Kiểm tra, rà soát mã nguồn (review)

![Kiểm tra tệp đặc tả API trong workspace](./docs/ai-evidence/Chat%20C/4.png)
*Hình 11 — Kiểm tra phạm vi tệp đặc tả API hiện có trong workspace trước khi đối chiếu với tệp ngoài.*

![Xác minh lỗi số 1: thiếu sự kiện app_start và app_stop](./docs/ai-evidence/Chat%20D/1.png)
*Hình 12 — Rà soát 5 vấn đề cần cải thiện và bảng xác nhận mục 1 (thiếu phát `app_start`/`app_stop` cho báo cáo sử dụng).*

![Xác minh lỗi số 1 và số 2: thiếu khóa luồng trong storage.py](./docs/ai-evidence/Chat%20D/2.png)
*Hình 13 — Bảng đối chiếu mục 1 và mục 2 (dùng chung kết nối SQLite đa luồng thiếu `threading.RLock()`).*

![Xác minh lỗi số 3 và số 4: re-sync DNS và CATEGORY_OPTIONS](./docs/ai-evidence/Chat%20D/3.png)
*Hình 14 — Bảng đối chiếu mục 3 (chưa re-sync DNS sau offline >7 ngày) và mục 4 (thiếu `adult_sim`, sai nhãn `uncategorized`).*

![Xác minh lỗi số 4 và số 5: event_dedupe_sec cho DnsProxy](./docs/ai-evidence/Chat%20D/4.png)
*Hình 15 — Bảng đối chiếu mục 4 và mục 5 (chưa truyền `event_dedupe_sec=2.0` vào `DnsProxy` gây nhiều thông báo lặp).*

### 4.5. Debug, vá lỗi & kiểm thử

![Tổng kết vá 5 lỗi và kết quả kiểm thử 71/71 test PASS](./docs/ai-evidence/Chat%20D/6.png)
*Hình 16 — Tổng kết các điểm đã vá trên 5 vấn đề kỹ thuật cùng kết quả chạy bộ kiểm thử đơn vị (`71/71 test PASS`, trong đó `test_agent_milestone3.py` đạt `8/8`).*

---

## 5. Cam kết tự kiểm chứng & hiểu mã nguồn

Tôi cam kết đã đọc hiểu, tự kiểm chứng và chịu trách nhiệm hoàn toàn với toàn bộ mã nguồn của đồ án. Cụ thể, các điểm kỹ thuật nêu trong báo cáo này đều đã được đối chiếu trực tiếp với code hiện tại trong thư mục đồ án:

- **Bảo mật lưu trữ & khóa luồng (`agent/service/storage.py`):** Đã kiểm tra việc mã hóa DPAPI theo cờ `_DPAPI_LOCAL_MACHINE = 0x04`, hàm `secure_data_dir()` gọi `icacls` khóa quyền thư mục dữ liệu (lưu ý rủi ro: khi khởi tạo với `apply_acl=False` trên máy thật phải tự khóa ACL thư mục), và khóa `self._lock = threading.RLock()` bảo vệ truy cập SQLite đa luồng (kiểm chứng bởi `test_storage_thread_safety_with_lock` trong `tests/unit/test_agent_storage.py`).
- **Tách cấu hình độc lập (`agent/service/config.py`):** Đã xác nhận `storage.py` chỉ import 3 hằng số `DEFAULT_OFFLINE_MAX_DAYS`, `EVENT_FIELDS`, `VALID_EVENT_TYPES` từ `config.py`; các thông số `HEARTBEAT_INTERVAL_SEC = 60`, `TRAY_ALIVE_TIMEOUT_SEC = 30`, `AgentConfig` và `load_config()` nằm hoàn toàn độc lập ở `config.py`.
- **Bảo mật kênh truyền & toàn vẹn chính sách (`agent/service/api_client.py`):** Đã đối chiếu `ctx.minimum_version = ssl.TLSVersion.TLSv1_2`, cơ chế ghim chứng chỉ SHA-256 trong `_PinnedNetworkStream` (ném `CertificatePinningError` nếu dấu vân tay không khớp), và xác thực chữ ký trong `verify_policy_hmac()` dùng `hmac.compare_digest` với `hashlib.sha256`.
- **Theo dõi ứng dụng & đồng bộ DNS sau offline (`agent/service/app_blocker.py`, `agent/tray/tray_app.py`, `agent/service/service.py`):** Đã kiểm tra hàm `get_foreground_app_name()` chỉ lấy tên tiến trình qua `GetForegroundWindow` (không thu thập tiêu đề cửa sổ), `tray_app.py` gửi `active_app` kèm gói `tray_alive` mỗi `10.0` giây, cờ `self._dns_relaxed_for_offline` buộc `sync_once()` nạp lại luật DNS kể cả khi `policy_version` không đổi, và `_build_dns_proxy()` khởi tạo `DnsProxy` với `event_dedupe_sec=2.0` (kiểm chứng bởi `test_m3_dns_resync_after_offline_recovery_and_dedupe` và `test_m3_tracks_foreground_app_start_and_stop` trong `tests/unit/test_agent_milestone3.py`).
- **Nhãn danh mục trên Dashboard (`dashboard/router.py`):** Đã kiểm tra `CATEGORY_OPTIONS` chứa đầy đủ `("adult_sim", "Không phù hợp lứa tuổi")` và `("uncategorized", "Chưa phân loại")`, khớp với các assertion trong `tests/unit/test_dashboard_ui.py` (dòng 154–155).
- **Giới hạn kiểm chứng đã lưu ý:** Trong phiên vá 5 lỗi nêu tại Hình 16, file `tests/unit/test_agent_milestone3.py` đã được chạy lại đạt `8/8` ngay sau lần chỉnh cuối; việc kiểm thử trên máy Windows sạch ngoài bộ unit test vẫn là phần cần thực hiện riêng trước khi nghiệm thu cuối cùng.
