# Báo cáo sử dụng AI trong đồ án (`AI_USAGE_FINAL.md`)

> Đồ án môn học **Mạng máy tính**

## Phần A - Thành viên: Bùi Quốc Cường - MSSV: 25120032

> Nguồn nội dung gốc: `docs/AI_USAGE.md` (giữ nguyên toàn bộ nội dung, số liệu, 16 đường dẫn ảnh minh chứng và cam kết).

### 1. Mục đích & phạm vi sử dụng AI trong đồ án

Trong quá trình thực hiện đồ án, AI được sử dụng như **trợ lý kỹ thuật hỗ trợ học tập và rà soát mã nguồn**, tuyệt đối không thay thế việc hiểu kiến trúc, kiểm chứng logic và chịu trách nhiệm về mã nguồn nộp bài.

Phạm vi sử dụng AI trong đồ án tập trung hoàn toàn vào **5 hoạt động**:

1. **Hỏi đáp kỹ thuật & giải thích kiến thức:** Làm rõ các khái niệm Mạng máy tính, bảo mật và cấu trúc mã nguồn (DPAPI, ACL thư mục, JWT `access_token` vs mã ghép nối `enroll_code`, TLS 1.2+, HTTPS, SHA-256, HMAC-SHA256, lý do tách module `config.py` và `storage.py`).
2. **Lập kế hoạch triển khai:** Sắp xếp thứ tự công việc theo từng mốc (cụ thể là các bước tiếp theo của Mốc 1 sau khi hoàn tất `config.py` và `storage.py`).
3. **Kiểm tra, rà soát (review) mã nguồn & kiểm thử:** Đối chiếu tệp đặc tả API trong workspace và xác minh danh sách 5 lỗi/thiếu sót kỹ thuật trên code thực tế trước khi test và demo.
4. **Vẽ sơ đồ quan hệ module:** Trực quan hóa luồng phụ thuộc trực tiếp và gián tiếp giữa `config.py` và `storage.py` bằng sơ đồ Mermaid.
5. **Debug & khắc phục lỗi (fix bug) kèm kiểm thử:** Hỗ trợ khoanh vùng nguyên nhân gốc, vá 5 lỗi đã xác nhận và bổ sung/chạy lại kiểm thử đơn vị (`pytest`).

---

### 2. Công cụ AI đã sử dụng

- **Môi trường / công cụ:** Google Antigravity.
- **Mô hình AI:** Gemini.
- **Thời gian ghi nhận các phiên minh chứng:** 11/2026 - 12/2026 (khớp với ảnh chụp thực tế tại mục 4).

---

### 3. Chi tiết các hạng mục có hỗ trợ của AI

| Hạng mục | Vai trò của AI | Phần sinh viên tự thực hiện & kiểm chứng |
|---|---|---|
| **Hỏi đáp kỹ thuật (kiến thức nền & bảo mật)** | Giải thích cơ chế mã hóa Windows DPAPI (`_DPAPI_LOCAL_MACHINE = 0x04`, `win32crypt`) kết hợp khóa ACL bằng `icacls`; phân biệt `enroll_code` (8 ký tự, dùng 1 lần, hạn 10 phút) với `access_token` (JWT 15 phút); giải thích vai trò tách `config.py` và `storage.py`; giải thích TLS 1.2+ (`minimum_version = TLSv1_2`), mô hình `HTTP + TLS = HTTPS` (cổng `8443`), hàm băm SHA-256 và chữ ký `HMAC-SHA256`. | Đặt câu hỏi phản biện lại khi chưa rõ (ví dụ phân biệt `enroll_code` với `access_token`, kiểm tra lại mối quan hệ giữa TLS và HTTP); đối chiếu trực tiếp khái niệm với các hàm thực tế trong `agent/service/storage.py` và `agent/service/api_client.py`. |
| **Vẽ sơ đồ kiến trúc module** | Dựng sơ đồ Mermaid `flowchart LR` thể hiện quan hệ giữa `config.py` và `storage.py` (3 hằng số import trực tiếp: `DEFAULT_OFFLINE_MAX_DAYS`, `EVENT_FIELDS`, `VALID_EVENT_TYPES`; `load_config()` truyền `cfg.db_path` gián tiếp qua caller). | Kiểm tra lại câu lệnh import trong `agent/service/storage.py` (dòng 16) và xác nhận `config.py` hoàn toàn độc lập, không import ngược lại `storage.py`. |
| **Lập kế hoạch triển khai (Mốc 1)** | Gợi ý lộ trình 3 bước tiếp theo sau khi xong `config.py` và `storage.py`: (1) viết `api_client.py` (TLS 1.2+, certificate pinning SHA-256, HMAC-SHA256 và xử lý mã lỗi `401`/`429`/`5xx`), (2) dựng khung `ipc_server.py` và `tray_app.py`, (3) hoàn thiện `service.py` kèm cơ chế dừng khi quá `TRAY_ALIVE_TIMEOUT_SEC` (30 giây). | Rà soát đối chiếu các hằng số và hợp đồng giao tiếp trong mã nguồn (`HEARTBEAT_INTERVAL_SEC = 60`, `TRAY_ALIVE_TIMEOUT_SEC = 30`, `TRAY_ALIVE_INTERVAL_SEC = 10.0`), tự quyết định thứ tự thực hiện và kiểm tra sau từng bước. |
| **Kiểm tra, review mã nguồn & đối chiếu lỗi** | Kiểm tra phạm vi tệp đặc tả API trong workspace; rà soát đối chiếu 5 điểm cần cải thiện trên mã nguồn thực tế (`app_start`/`app_stop` cho báo cáo, thiếu khóa luồng trong `storage.py`, re-sync DNS sau >7 ngày offline, thiếu `adult_sim` và sai nhãn `uncategorized` trong `CATEGORY_OPTIONS`, thiếu `event_dedupe_sec=2.0` khi khởi tạo `DnsProxy`). | Chủ động chỉ ra 5 nghi vấn cần rà soát kèm ảnh ngữ cảnh; đọc lại các dòng lỗi thực tế tại `agent/service/service.py`, `agent/service/storage.py`, `agent/service/app_blocker.py`, `agent/tray/tray_app.py` và `dashboard/router.py` để xác nhận từng lỗi là có thật trước khi sửa. |
| **Debug, vá lỗi & kiểm thử đơn vị** | Hỗ trợ xác định điểm cần sửa và kiểm thử hồi quy cho cả 5 lỗi đã xác nhận: thêm `get_foreground_app_name()` và gửi `active_app` qua `tray_alive` để phát `app_start`/`app_stop`; bọc `threading.RLock()` trong `AgentStorage`; thêm cờ `_dns_relaxed_for_offline` buộc `sync_once()` đồng bộ lại DNS sau offline >7 ngày; bổ sung `("adult_sim", "Không phù hợp lứa tuổi")` và đổi nhãn `uncategorized` thành `"Chưa phân loại"`; truyền `event_dedupe_sec=2.0` vào `DnsProxy` trong `_build_dns_proxy()`. | Tự rà soát thay đổi mã nguồn (`9 files changed +425 -116`), kiểm tra các assertion trong `tests/unit/test_dashboard_ui.py` và các test mới trong `tests/unit/test_agent_storage.py` (`test_storage_thread_safety_with_lock`), `tests/unit/test_agent_milestone3.py` (`test_m3_dns_resync_after_offline_recovery_and_dedupe`, `test_m3_tracks_foreground_app_start_and_stop`), xác nhận kết quả `71/71 test PASS` (trong đó riêng `test_agent_milestone3.py` đạt `8/8` sau lần chỉnh cuối). |

---

### 4. Minh chứng hội thoại tiêu biểu

Các ảnh chụp thực tế từ cửa sổ làm việc được lưu trong `./docs/ai-evidence/` theo từng nhóm hội thoại:

#### 4.1. Hỏi đáp kỹ thuật & giải thích kiến thức

![Giải thích cơ chế mã hóa DPAPI trong storage.py](./docs/ai-evidence/Chat%20A/1.png)
*Hình 1 - Hỏi đáp về cơ chế mã hóa Windows DPAPI (`_DPAPI_LOCAL_MACHINE`) và khóa quyền thư mục `icacls` trong `storage.py`.*

![Câu hỏi và mở đầu giải thích vai trò config.py và storage.py](./docs/ai-evidence/Chat%20A/2.png)
*Hình 2 - Câu hỏi và phần mở đầu giải thích lý do dự án cần cả `config.py` và `storage.py`.*

![Giải thích chi tiết việc tách riêng config.py và storage.py](./docs/ai-evidence/Chat%20A/3.png)
*Hình 3 - Giải thích chi tiết vai trò của từng tệp và lợi ích khi tách riêng cấu hình với lưu trữ SQLite.*

![Giải thích JWT access_token và cơ chế làm mới](./docs/ai-evidence/Chat%20A/4.png)
*Hình 4 - Hỏi đáp về `access_token`, cách gửi kèm `Authorization: Bearer` và cơ chế refresh khi gặp `401 token_expired`.*

![Phân biệt enroll_code và access_token](./docs/ai-evidence/Chat%20A/5.png)
*Hình 5 - Câu hỏi phản biện giúp phân biệt rõ mã ghép nối `enroll_code` (8 ký tự, 10 phút) với JWT `access_token` (15 phút).*

![Giải thích giao thức TLS 1.2+ trong đồ án](./docs/ai-evidence/Chat%20C/1.png)
*Hình 6 - Hỏi đáp về chuẩn `TLS 1.2+` (`minimum_version = TLSv1_2`), vai trò chống nghe lén và hạ cấp giao thức.*

![Xác nhận mô hình HTTP kết hợp TLS tạo thành HTTPS](./docs/ai-evidence/Chat%20C/2.png)
*Hình 7 - Xác nhận lại cách `HTTP` bọc trong đường hầm `TLS` trên `TCP` để tạo `HTTPS` (dùng cổng `8443` trong đồ án).*

![Giải thích hàm băm SHA-256 và chữ ký HMAC-SHA256](./docs/ai-evidence/Chat%20C/3.png)
*Hình 8 - Hỏi đáp về ứng dụng của SHA-256 (ghim chứng chỉ, nhận diện tệp `.exe`) và chữ ký `HMAC-SHA256` bảo vệ chính sách JSON.*

#### 4.2. Vẽ sơ đồ quan hệ module

![Sơ đồ Mermaid liên hệ giữa config.py và storage.py](./docs/ai-evidence/Chat%20A/6.png)
*Hình 9 - Sơ đồ Mermaid `flowchart LR` mô tả luồng import trực tiếp và truyền `cfg.db_path` gián tiếp giữa `config.py` và `storage.py`.*

#### 4.3. Lập kế hoạch triển khai

![Kế hoạch 3 bước tiếp theo của Mốc 1](./docs/ai-evidence/Chat%20B/1.png)
*Hình 10 - Kế hoạch 3 bước triển khai Mốc 1 (`api_client.py`, `ipc_server.py`/`tray_app.py`, `service.py`) sau khi hoàn thành `config.py` và `storage.py`.*

#### 4.4. Kiểm tra, rà soát mã nguồn (review)

![Kiểm tra tệp đặc tả API trong workspace](./docs/ai-evidence/Chat%20C/4.png)
*Hình 11 - Kiểm tra phạm vi tệp đặc tả API hiện có trong workspace trước khi đối chiếu với tệp ngoài.*

![Xác minh lỗi số 1: thiếu sự kiện app_start và app_stop](./docs/ai-evidence/Chat%20D/1.png)
*Hình 12 - Rà soát 5 vấn đề cần cải thiện và bảng xác nhận mục 1 (thiếu phát `app_start`/`app_stop` cho báo cáo sử dụng).*

![Xác minh lỗi số 1 và số 2: thiếu khóa luồng trong storage.py](./docs/ai-evidence/Chat%20D/2.png)
*Hình 13 - Bảng đối chiếu mục 1 và mục 2 (dùng chung kết nối SQLite đa luồng thiếu `threading.RLock()`).*

![Xác minh lỗi số 3 và số 4: re-sync DNS và CATEGORY_OPTIONS](./docs/ai-evidence/Chat%20D/3.png)
*Hình 14 - Bảng đối chiếu mục 3 (chưa re-sync DNS sau offline >7 ngày) và mục 4 (thiếu `adult_sim`, sai nhãn `uncategorized`).*

![Xác minh lỗi số 4 và số 5: event_dedupe_sec cho DnsProxy](./docs/ai-evidence/Chat%20D/4.png)
*Hình 15 - Bảng đối chiếu mục 4 và mục 5 (chưa truyền `event_dedupe_sec=2.0` vào `DnsProxy` gây nhiều thông báo lặp).*

#### 4.5. Debug, vá lỗi & kiểm thử

![Tổng kết vá 5 lỗi và kết quả kiểm thử 71/71 test PASS](./docs/ai-evidence/Chat%20D/6.png)
*Hình 16 - Tổng kết các điểm đã vá trên 5 vấn đề kỹ thuật cùng kết quả chạy bộ kiểm thử đơn vị (`71/71 test PASS`, trong đó `test_agent_milestone3.py` đạt `8/8`).*

---

## Phần B - Thành viên: Nguyễn Văn Chương - MSSV: 25120030

> Nguồn nội dung gốc: `AI_USAGE_CHUONG.md` (giữ nguyên toàn bộ hạng mục, mô tả kỹ thuật, tên tệp và số liệu gốc; trình bày lại theo cấu trúc 5 mục của `docs/AI_USAGE.md`).

### 1. Mục đích & phạm vi sử dụng AI trong đồ án

**Vai trò trong đồ án OpenGuard Kids:** Phụ trách **Máy chủ FastAPI + SQLite (`server/`)**, **Dashboard Phụ huynh (`dashboard/`)**, **tài liệu `PRIVACY.md` & `THREATMODEL.md`**, **phụ lục kỹ thuật M3-M4** và hỗ trợ kiểm thử tích hợp / triển khai 2 máy (Host - Máy ảo).

**Nguyên tắc & mục đích sử dụng AI cá nhân:**

- Xem AI là **công cụ hỗ trợ viết khung mã nguồn, gợi ý ca kiểm thử và rà soát lỗi biên** - không sao chép mù quáng.
- Tự đọc hiểu, đối chiếu hợp đồng API của nhóm (`docs/api_contract.md`), chỉnh sửa cho khớp thực tế và chạy kiểm thử tự động (`pytest`) trước mỗi lần tạo Pull Request (`feat/Chuong`).
- Không đưa mật khẩu thật hay dữ liệu cá nhân thật vào hội thoại; toàn bộ số liệu hiệu năng M4 đều tự chạy đo thực nghiệm trên máy Windows 11 của bản thân.

**Phạm vi các hạng mục sử dụng AI hỗ trợ gồm 6 nhóm công việc:**

1. Chốt Hợp đồng API & Cơ sở dữ liệu.
2. Xây dựng API Máy chủ & Bảo mật (`server/`).
3. Dashboard Phụ huynh (`dashboard/`).
4. Rà soát bảo mật & Vá lỗi sau khi review.
5. Tài liệu bảo mật & Phụ lục M3, M4.
6. Hỗ trợ chạy thử 2 máy & Kịch bản demo.

---

### 2. Công cụ AI đã sử dụng

- **Môi trường / công cụ:** Google Antigravity.
- **Mô hình AI:** Gemini.
- **Vai trò của công cụ AI:** Đóng vai trò trợ lý lập trình, tra cứu chuẩn kỹ thuật và hỗ trợ rà soát mã nguồn.
- **Nhánh làm việc được ghi nhận:** `feat/Chuong` (nhật ký gốc không ghi cụ thể mốc thời gian theo tháng).

---

### 3. Chi tiết các hạng mục có hỗ trợ của AI

| Hạng mục | Vai trò của AI | Phần sinh viên tự thực hiện & kiểm chứng |
|---|---|---|
| **1. Chốt Hợp đồng API & Cơ sở dữ liệu** | Gợi ý cấu trúc tài liệu REST/WebSocket và khung migration Alembic cho SQLite (WAL + Foreign Keys). | Tự rà soát theo từng yêu cầu đề bài (`F1-F5`, `NT1-NT6`), đồng bộ lại với hợp đồng API đã thống nhất cùng 2 bạn còn lại rồi tự chạy kiểm thử migration và `seed.py`. **Tệp liên quan:** `server/models.py`, `server/alembic/`, `server/seed.py`. |
| **2. Xây dựng API Máy chủ & Bảo mật (`server/`)** | Hỗ trợ viết khung các router FastAPI (đăng nhập Argon2id, ghép đôi mã 8 ký tự, chính sách ký `HMAC-SHA256`, WebSocket, sự kiện 7 trường, báo cáo, xóa dữ liệu 90 ngày) và gợi ý unit test. | Tự kiểm tra kỹ phân quyền chống IDOR ở tầng truy vấn SQL (`get_authorized_child`), thiết lập TLS 1.2+ (`run_tls.py`), chạy xác minh toàn bộ bộ test server trước khi merge. **Tệp liên quan:** `server/routers/`, `server/security.py`, `server/deps.py`, `server/rate_limit.py`, `tests/unit/test_server_*.py`. |
| **3. Dashboard Phụ huynh (`dashboard/`)** | Gợi ý khung giao diện Jinja2 + HTMX chạy offline không dùng CDN và cấu trúc responsive cho điện thoại. | Tự kiểm thử từng luồng thao tác trên trình duyệt máy tính & điện thoại (tạo mã ghép, đặt luật, gửi lệnh khóa/+15 phút, duyệt yêu cầu, xem biểu đồ ngày/tuần, xuất CSV/PDF, xóa dữ liệu). **Tệp liên quan:** `dashboard/router.py`, `dashboard/templates/`, `tests/unit/test_dashboard_ui.py`. |
| **4. Rà soát bảo mật & Vá lỗi sau khi review** | Hỗ trợ phân tích nguyên nhân lỗi bảo mật, lỗi biên khi chạy liên máy (Host <-> Máy ảo `Win10-Child`) và gợi ý hướng vá gọn. | Tự kiểm chứng từng lỗi và viết test hồi quy xác nhận: khóa `X-Forwarded-For` sau cờ `trust_proxy_headers=False`, chống CSV Formula Injection (`=`, `+`, `-`, `@`), reset `failed_attempts = 0` khi hết khóa 15 phút, bỏ mặc định `consent_accepted=True` (NĐ 13/2023), và vá lỗi tồn đọng `agent.db` gây `HTTP 403` khi re-enroll thiết bị mới. **Tệp liên quan:** `server/config.py`, `server/routers/auth.py`, `server/routers/reports.py`, `agent/service/storage.py`, `agent/service/api_client.py`, `agent/service/service.py`. |
| **5. Tài liệu bảo mật & Phụ lục M3, M4** | Hỗ trợ cấu trúc bảng 4 cột `PRIVACY.md`, 12 mục STRIDE + ASVS trong `THREATMODEL.md`, viết khung script benchmark (`scripts/benchmark_m4.py`) và định dạng trình bày báo cáo. | Tự chạy script benchmark thật trên máy Windows 11 (N = 30-50 mẫu mỗi chỉ số), tự đối chiếu kết quả thử nghiệm 9 kỹ thuật vượt rào M3 với hành vi thực tế của hệ thống trước khi chốt vào báo cáo. **Tệp liên quan:** `docs/PRIVACY.md`, `docs/THREATMODEL.md`, `docs/appendix_m3_m4.md`, `scripts/benchmark_m4.py`. |
| **6. Hỗ trợ chạy thử 2 máy & Kịch bản demo** | Hỗ trợ viết 3 script khởi chạy/dọn trạng thái nhanh trên Windows và phác thảo kịch bản quay demo. | Tự triển khai chạy thử thực tế giữa Máy chính (Dashboard Phụ huynh) và Máy ảo `Win10-Child` (Học sinh), phát hiện vấn đề phiên bản Python 3.15 alpha vs 3.13 và tinh chỉnh lại thao tác chạy thực tế. **Tệp liên quan:** `scripts/start_server.bat`, `scripts/start_child.bat`, `scripts/reset_agent.bat`. |

---

### 4. Điểm tự phát hiện, chỉnh sửa & minh chứng kiểm chứng

> Khác với Phần A (minh chứng bằng ảnh chụp hội thoại), nhật ký gốc của Chương ghi nhận minh chứng bằng các điểm tự phát hiện/chỉnh sửa từ gợi ý ban đầu, kết quả unit test hồi quy và số liệu đo thực nghiệm M4:

1. **Điều chỉnh code bám sát hợp đồng API của nhóm:** Ở những ngày đầu khi nhóm chốt lại `api_contract.md`, mình tự rà và chỉnh lại toàn bộ payload, mã lỗi và đường dẫn trên nhánh `feat/Chuong` để đồng bộ hoàn toàn với phần Agent và DNS của hai bạn còn lại.
2. **Xử lý lỗ hổng thực tế qua rà soát chéo:** Các lỗi như tin tưởng `X-Forwarded-For` mặc định, chưa lọc công thức CSV khi xuất file, chưa reset `failed_attempts` sau 15 phút hay để checkbox đồng ý NĐ 13/2023 tích sẵn đều được mình kiểm tra lại và viết unit test chặn tái diễn (`31/31` test phần Server/Dashboard/DNS pass).
3. **Truy vết và sửa lỗi `HTTP 403` khi test 2 máy thật - ảo:** Khi thu hồi thiết bị và ghép mã mới nhiều lần giữa máy thật và máy ảo, mình gặp lỗi `HTTP 403` do `agent.db` còn giữ hàng đợi sự kiện mang `device_id` cũ. Mình đã khoanh vùng nguyên nhân tại `events.py` và `storage.py`, tự bổ sung cơ chế dọn trạng thái khi re-enroll, cờ `--reset` và script `reset_agent.bat` mà vẫn giữ nguyên cơ chế chống chạy ẩn 30 giây (`NT1/F5`).
4. **Dùng hoàn toàn số liệu đo thật cho M4:** Toàn bộ số liệu CPU/RAM (~82 MB RAM, p50 CPU 4.55% lúc cao điểm), độ trễ DNS (+0.40 ms p50 cho miền cho phép, 0.256 ms p50 cho miền chặn cục bộ) và độ trễ áp chính sách HTTPS/WSS (p50 = 11.67 ms, p95 = 14.26 ms) đều lấy trực tiếp từ kết quả chạy thật của `scripts/benchmark_m4.py`.

---

## Phần C - Thành viên: Thiều Quang Duy - MSSV: 25120051

> Nguồn nội dung gốc: `AI_USAGE_DUY.md` (giữ nguyên toàn bộ hạng mục, mô tả kỹ thuật, tên tệp, mã commit và số liệu gốc; trình bày lại theo cấu trúc tiêu đề của `AI_USAGE_FINAL.md`).

### 1. Mục đích & phạm vi sử dụng AI trong đồ án

- **Sinh viên thực hiện:** Thiều Quang Duy - MSSV: `25120051`
- **Vai trò trong đồ án OpenGuard Kids:** Bộ lọc DNS cục bộ (`agent/dns/`), Cổng minh bạch cho trẻ (`dashboard/child_router.py` và giao diện `dashboard/templates/child/`), kiểm thử đơn vị cho phần phụ trách (`tests/unit/test_dns_proxy.py`, `tests/unit/test_child_report_ui.py`), và phụ lục kỹ thuật M1-M2.

Trong quá trình làm đồ án, tôi dùng AI để hỗ trợ tra cứu nhanh đặc tả giao thức, dựng khung mã nguồn ban đầu, viết ca kiểm thử đơn vị và rà soát lỗi trước khi ghép nhánh vào `main`. Mọi đoạn mã, tệp dữ liệu và số liệu thực nghiệm trước khi đưa lên kho lưu trữ đều do tôi tự chạy thử, đối chiếu với yêu cầu đề bài và chịu trách nhiệm khi vấn đáp.

Phạm vi sử dụng AI nằm gọn trong 4 việc:

1. **Tra cứu kỹ thuật và dựng khung mô-đun DNS (`agent/dns/`):** Cấu trúc gói tin DNS theo RFC 1035 (header 12 byte, mã hóa/giải mã tên miền có con trỏ nén `0xC0`, phản hồi `NXDOMAIN` và `CNAME + A` cho SafeSearch), tách tên miền cấp hai (SLD) có xử lý đuôi `.vn`, và tổ chức luồng xử lý UDP đa luồng.
2. **Xây dựng giao diện và bộ định tuyến cổng trẻ em (`/child/*`):** Các tuyến `/child/login`, `/child/logout`, `/child/report`, `/child/report-partial`, `/child/requests`, `/child/privacy`, kiểm tra quyền `child-view` chống IDOR và cơ chế CSRF.
3. **Viết kiểm thử đơn vị và rà soát lỗi trước khi gộp PR:** Bổ sung kiểm thử cho các trường hợp biên của bộ lọc DNS, kiểm tra đồng bộ nhãn nhật ký kiểm toán giữa máy chủ và cổng trẻ em (PR #16).
4. **Hỗ trợ biên tập phụ lục kỹ thuật M1-M2:** Rà soát bố cục văn bản, bảng so sánh 4 phương án chặn theo 5 tiêu chí và đối chiếu mô tả gói tin với kết quả bắt gói thực tế bằng `tcpdump` và `dig`.

---

### 2. Công cụ AI đã sử dụng

- **Môi trường / công cụ:** Google Antigravity.
- **Mô hình AI:** Gemini.
- **Thời gian thực hiện:** Tháng 12/2026 (khớp các mốc commit `8c9ca0d` ngày 15/12, `08de3ee` ngày 23/12, `fd110f9` ngày 25/12 và hoàn thiện tài liệu ngày 28/12).

---

### 3. Chi tiết các hạng mục có hỗ trợ của AI

| Hạng mục | Vai trò của AI | Phần sinh viên tự thực hiện & kiểm chứng |
|---|---|---|
| **Bộ lọc DNS cục bộ (`agent/dns/`)** | Hỗ trợ dựng khung codec gói tin RFC 1035 (`packet.py`), tiện ích chuẩn hóa/khớp tên miền (`domain_utils.py`), bộ máy đánh giá luật 7 mức ưu tiên (`policy.py`), cấu hình SafeSearch (`safesearch.py`), danh mục phân loại (`categories.py`) và máy chủ UDP lắng nghe cục bộ (`proxy.py`, `__main__.py`). | Đọc lại từng tệp mã nguồn để nắm rõ thứ tự 7 tầng trong `DnsPolicyEngine.evaluate()` và cách hoán đổi cấu hình an toàn luồng khi cập nhật luật; kiểm tra dữ liệu trong `agent/dns/data/domain_catalog.json` đủ **245 tên miền** thuộc 6 nhóm (`education`: 60, `entertainment`: 39, `social`: 39, `games`: 42, `inappropriate_sim`: 35, `uncategorized`: 30), xác nhận không chứa bất kỳ tên miền nội dung người lớn thật nào (nhóm `inappropriate_sim` chỉ dùng tên miền mô phỏng an toàn theo RFC 2606). Kiểm tra bộ `agent/dns/data/test_domains_50.json` gồm 20 miền giáo dục cho phép, 20 miền bị chặn và 10 trường hợp đặc biệt. |
| **Cổng minh bạch cho trẻ (`dashboard/child_router.py`, `dashboard/templates/child/`)** | Hỗ trợ dựng các route `/child/login`, `/child/logout`, `/child/report`, `/child/report-partial`, `/child/requests` và mẫu HTML tương thích trình duyệt di động (`login.html`, `report.html`, `partials/report_body.html`). | Đối chiếu nguồn dữ liệu của `/child/report` để bảo đảm trẻ xem đúng cùng bộ số liệu thời gian, top ứng dụng, top tên miền và nhật ký thay đổi luật như phía phụ huynh (NT2, NT5). Kiểm tra hàm `_require_child_auth()` và `_check_csrf_token()` để chặn truy cập chéo hồ sơ trẻ khác (IDOR) và bảo vệ thao tác POST. |
| **Rà soát lỗi và vá trước khi gộp nhánh (PR #16, commit `fd110f9`)** | Hỗ trợ đối chiếu tên sự kiện kiểm toán thực tế từ `server/` với `dashboard/child_router.py`, rà soát điều kiện khóa cứng danh sách NT6 và xử lý sự kiện từ tên miền DoH canary. | Tự kiểm tra thay đổi trên 6 tệp trước khi tạo PR #16: bổ sung đầy đủ nhãn tiếng Việt trong `ACTION_LABELS_VI` và `_format_audit_summary()` cho các action thật (`command_issued`, `data_wiped`, `child_created`, `enroll_code_created`, `device_enrolled`, `device_revoked`, `clock_tamper_detected`, `retention_purge`, `ip_rate_limited`); khóa cứng `HARDCODED_NT6_DOMAINS` (`111.gov.vn`, `tongdai111.vn`) và thêm alias nhóm (`gambling`, `violence`, `malware` -> `inappropriate_sim`) trong `agent/dns/categories.py`; đặt `suppress_event=True` cho 3 tên miền canary (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`) để không tạo bản ghi chặn thừa trong nhật ký. |
| **Kiểm thử đơn vị (`tests/unit/test_dns_proxy.py`, `tests/unit/test_child_report_ui.py`)** | Hỗ trợ viết các ca kiểm thử cho bộ giải mã DNS, luật ưu tiên, SafeSearch, đối phó DoH, phân quyền `child-view` và đối chiếu báo cáo phụ huynh - trẻ. | Tự chạy kiểm thử trên môi trường cục bộ bằng `.venv/bin/pytest tests/unit/test_dns_proxy.py tests/unit/test_child_report_ui.py -v`, xác nhận **17/17 ca đạt** (14 ca DNS và 3 ca cổng trẻ em), sau đó chạy lại cùng bộ kiểm thử server/dashboard để bảo đảm không gây hồi quy sau khi sửa PR #16. |
| **Phụ lục kỹ thuật M1-M2** | Hỗ trợ rà soát cấu trúc mục M1 (luồng gói tin) và M2 (bảng so sánh 4 phương án: tệp `hosts`, DNS proxy cục bộ, proxy HTTP(S), WFP theo 5 tiêu chí). | Tự chạy thực nghiệm trực tiếp trên máy Linux bằng `sudo tcpdump -i lo -nn -vvv udp port 5353`, `python -m agent.dns --port 5353` và `dig @127.0.0.1 -p 5353` cho `m.example-social.test` và `www.google.com`; tự chụp ảnh màn hình kết quả thật (`TXID = 46959` trả `NXDomain` trong `0,72 ms`; `TXID = 31389` trả `CNAME forcesafesearch.google.com.` + `A 216.239.38.120`) và chỉnh lại các chi tiết mô tả sai cờ dòng lệnh trong bản nháp AI tạo ra. |

---
