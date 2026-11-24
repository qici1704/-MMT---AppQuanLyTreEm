# Hợp đồng API & Giao tiếp nội bộ — OpenGuard Kids

Tài liệu chốt giao diện giữa **Người 1 (Windows Agent)**, **Người 2 (FastAPI Server)** và **Người 3 (DNS Proxy)** theo đề `QuanLyMayTinhTreEm.md`.

## 1. Quy ước chung & Bảo mật kênh truyền (F5)

- **Base URL:** `https://<server-host>:8443/api/v1` (bắt buộc **TLS 1.2+**; lab dùng CA tự ký).
- **Certificate Pinning:** Agent kiểm tra SHA-256 fingerprint của chứng chỉ server; không khớp thì ngắt kết nối.
- **Xác thực thiết bị:** `Authorization: Bearer <access_token>` (hạn **15 phút**), gắn với `device_id`. Refresh bằng `refresh_token`. Nếu thiết bị bị thu hồi, server trả `401` kèm `{"code": "device_revoked"}`.
- **Định dạng thời gian:** ISO-8601 UTC (`2026-11-22T10:30:00Z`).
- **Xác thực toàn vẹn chính sách (HMAC):**
  - Server ký `policy` bằng `HMAC-SHA256(hmac_secret, canonical_json(policy))`, trong đó `canonical_json` dùng `json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`.
  - Agent kiểm tra `hmac_sha256` và `policy_version >= local_version` trước khi áp dụng; sai thì từ chối và giữ chính sách hợp lệ cũ.

---

## 2. REST API: Agent ↔ Server (Người 1 ↔ Người 2)

### 2.1. Ghép đôi thiết bị — `POST /enroll`
Không cần Bearer token. Ghi nhận sự đồng ý của phụ huynh (NĐ 13/2023).

**Request:**
```json
{
  "enroll_code": "A1B2C3D4",
  "device_fingerprint": "sha256-of-machine-guid-and-hw",
  "device_name": "DESKTOP-KID01",
  "os_version": "Windows 11 23H2"
}
```
**Response `200 OK`:**
```json
{
  "device_id": "dev_01JXYZ",
  "child_id": "ch_01JABC",
  "child_name": "Minh",
  "access_token": "<jwt-15m>",
  "refresh_token": "<opaque-token>",
  "hmac_secret": "<hex-32-bytes>",
  "server_time": "2026-11-22T10:30:00Z"
}
```
*Lỗi:* `400` mã sai/hết hạn (>10 phút), `409` mã đã dùng.

### 2.2. Làm mới token — `POST /auth/refresh`
**Request:** `{"device_id": "dev_01JXYZ", "refresh_token": "<opaque-token>"}`  
**Response `200 OK`:** `{"access_token": "<jwt-15m>", "refresh_token": "<opaque-token>"}`  
*Lỗi:* `401` (`token_invalid` hoặc `device_revoked`).

### 2.3. Nhịp tim 60 giây — `POST /heartbeat`
Agent gửi mỗi 60s để đối chiếu giờ server (M6), kiểm tra phiên bản luật và nhận lệnh chờ khi WebSocket gián đoạn.

**Request:**
```json
{
  "device_id": "dev_01JXYZ",
  "policy_version": 3,
  "quota_used_sec": 1820,
  "agent_state": "active",
  "client_time": "2026-11-22T10:31:00Z",
  "clock_tamper_detected": false
}
```
**Response `200 OK`:**
```json
{
  "server_time": "2026-11-22T10:31:01Z",
  "latest_policy_version": 4,
  "pending_commands": [
    {
      "command_id": "cmd_01J999",
      "type": "add_time",
      "payload": {"minutes": 15},
      "issued_by": "Phụ huynh A",
      "issued_at": "2026-11-22T10:30:55Z"
    }
  ]
}
```
- Nếu `latest_policy_version > policy_version`, agent gọi ngay `GET /policy`.
- Các `type` của command: `lock_now`, `unlock`, `add_time`, `wipe_cache`.

### 2.4. Tải chính sách — `GET /policy`
**Response `200 OK`:**
```json
{
  "policy": {
    "policy_id": "pol_01J444",
    "policy_version": 4,
    "child_id": "ch_01JABC",
    "updated_by": "Phụ huynh A",
    "updated_at": "2026-11-22T10:29:00Z",
    "offline_max_days": 7,
    "quota": {
      "weekday_minutes": 90,
      "weekend_minutes": 120,
      "idle_timeout_sec": 300,
      "warn_minutes": [10, 5, 1],
      "grace_period_sec": 60
    },
    "schedule_7x48": [
      "000000000000001111111111111111111111111111000000"
    ],
    "apps": {
      "mode": "blocklist",
      "rules": [
        {
          "name": "game.exe",
          "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "action": "block",
          "reason": "Trò chơi ngoài giờ cho phép"
        }
      ]
    },
    "dns": {
      "safe_search": true,
      "always_allow_domains": ["111.gov.vn", "moet.gov.vn", "edu.vn"],
      "allowed_domains": [],
      "blocked_domains": ["example-social.test"],
      "blocked_categories": ["social", "adult_sim"],
      "doh_blocklist": ["dns.google", "cloudflare-dns.com"]
    }
  },
  "hmac_sha256": "<hex-hmac>"
}
```
*Ghi chú `schedule_7x48`:* Mảng 7 chuỗi (Thứ 2 `[0]` → Chủ nhật `[6]`), mỗi chuỗi 48 ký tự (`1` = cho phép, `0` = khóa, mỗi ký tự = 30 phút từ `00:00`).

### 2.5. Gửi lô sự kiện — `POST /events`
Bắt buộc đúng lược đồ 7 trường của **F3** (NT2 — không URL đầy đủ, không tiêu đề cửa sổ).

**Request:**
```json
{
  "idempotency_key": "550e8400-e29b-41d4-a716-446655440000",
  "events": [
    {
      "ts": "2026-11-22T10:30:12Z",
      "device_id": "dev_01JXYZ",
      "child_id": "ch_01JABC",
      "type": "blocked_app",
      "subject": "game.exe",
      "duration_sec": 0,
      "policy_id": "pol_01J444"
    }
  ]
}
```
- `type` hợp lệ (enum cố định): `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`.
- `subject`: tên tiến trình (vd `notepad.exe`) hoặc tên miền cấp hai (vd `example.com`).
- **Chống trùng:** Server bỏ qua nếu `idempotency_key` đã xử lý; nếu dữ liệu trẻ đã bị xóa trước `ts` của lô cũ, server không chèn lại (F3/F5).

**Response `200 OK`:** `{"accepted": 1, "deduplicated": false}`

### 2.6. Xác nhận thực thi lệnh — `POST /commands/{command_id}/ack`
Agent chống thực thi trùng theo `command_id` (lưu `command_id` đã chạy trong SQLite cục bộ).

**Request:**
```json
{
  "status": "applied",
  "applied_at": "2026-11-22T10:30:57Z",
  "detail": "Added 15 minutes"
}
```
*Với lệnh `wipe_cache`:* Agent xóa toàn bộ sự kiện & log cục bộ rồi gửi `ack` (`status: "applied"`).

### 2.7. Yêu cầu từ trẻ — `POST /requests` & `GET /requests`
Phục vụ nút **Xin thêm giờ** và **Em nghĩ trang này bị chặn nhầm** trên Tray (NT3).

- **`POST /requests`**
  ```json
  {
    "type": "extra_time",
    "subject": "15",
    "message": "Em cần thêm 15 phút để nộp bài tập Toán"
  }
  ```
  (`type`: `extra_time` | `unblock_domain`; với `unblock_domain`, `subject` là tên miền cấp hai).
  **Response `201 Created`:** `{"request_id": "req_01J777", "status": "pending"}`
- **`GET /requests?limit=10`**
  Trả danh sách yêu cầu gần nhất kèm `status` (`pending` | `approved` | `rejected`) và `parent_reply` để Tray hiển thị phản hồi cho trẻ.

---

## 3. WebSocket: Lệnh khẩn & Báo đổi luật (Người 1 ↔ Người 2)

- **Endpoint:** `WSS /api/v1/ws/agent` (header `Authorization: Bearer <access_token>`).
- **Mục tiêu:** Lệnh khẩn hiệu lực ≤ 5 giây; đổi luật không phải chờ heartbeat 60 giây.
- **Tin nhắn Server → Agent:**
  - Báo đổi luật: `{"event": "policy_updated", "policy_version": 5}` → Agent gọi `GET /policy`.
  - Lệnh khẩn: `{"event": "command", "command_id": "cmd_01J999", "type": "lock_now", "payload": {}, "issued_by": "Phụ huynh A"}` → Agent thực thi và gọi `POST /commands/{command_id}/ack`.
  - Phản hồi yêu cầu của trẻ: `{"event": "request_resolved", "request_id": "req_01J777", "status": "approved", "parent_reply": "Mẹ đồng ý thêm 15 phút"}` → Agent đẩy thông báo ra Tray.
- **Reconnect:** Backoff mũ (1s → 2s → 4s → tối đa 30s); trong lúc mất WS, heartbeat 60s làm cơ chế dự phòng.

---

## 4. Giao tiếp nội bộ: Service ↔ DNS Proxy (Người 1 ↔ Người 3)

DNS Proxy (`agent/dns`) chạy trong tiến trình/luồng con của Service trên `127.0.0.1:53`.

- **Service gọi sang DNS Proxy:**
  ```python
  class DnsProxyInterface:
      def start(self, on_event: Callable[[dict], None]) -> None: ...
      def stop(self) -> None: ...
      def update_policy(self, dns_policy: dict, policy_id: str, updated_by: str) -> None: ...
  ```
  `dns_policy` truyền nguyên khối `policy["dns"]` từ mục 2.4. `always_allow_domains` (NT6) luôn có độ ưu tiên cao nhất.
- **DNS Proxy gọi ngược `on_event(event)` về Service:**
  ```python
  {
      "type": "blocked_domain",      # hoặc "domain_query"
      "subject": "example-social.test",  # tên miền cấp hai (SLD)
      "policy_id": "pol_01J444",
      "reason": "Thuộc nhóm Mạng xã hội (chính sách 6–11 tuổi)",
      "rule_owner": "Phụ huynh A",
      "ts": "2026-11-22T10:32:00Z"
  }
  ```
  Service chỉ lưu 7 trường chuẩn lên server và gửi `reason` + `rule_owner` sang Tray để giải thích cho trẻ (NT4).

---

## 5. Giao tiếp nội bộ: Service ↔ Tray UI (Người 1)

- **Kênh:** Named Pipe `\\.\pipe\OpenGuardKidsAgent` (mỗi thông điệp là 1 dòng JSON).
- **Tray → Service:**
  - `{"op": "tray_alive"}` (gửi định kỳ 10s; nếu Tray không khởi chạy được hoặc không hiển thị được icon → Agent tự dừng theo F5).
  - `{"op": "get_status"}` → trả `remaining_sec`, `locked`, `offline_mode`, `child_report_url`.
  - `{"op": "submit_request", "type": "extra_time"|"unblock_domain", "subject": "...", "message": "..."}`.
- **Service → Tray:**
  - `{"op": "notify_block", "kind": "app"|"domain", "subject": "...", "reason": "...", "rule_owner": "..."}`.
  - `{"op": "quota_warning", "minutes_left": 10|5|1, "grace_sec": 60}`.
  - `{"op": "request_resolved", "status": "approved"|"rejected", "parent_reply": "..."}`.

---

## 6. Mã lỗi HTTP chuẩn

| HTTP | `code` | Hành vi của Agent |
|---|---|---|
| `400` | `invalid_payload` / `enroll_code_expired` | Báo lỗi, không retry tự động |
| `401` | `token_expired` | Gọi `POST /auth/refresh` rồi thử lại 1 lần |
| `401` | `device_revoked` | Dừng áp luật, xóa token cục bộ, báo Tray cần ghép lại |
| `403` | `forbidden` | Ghi log lỗi, không retry |
| `429` | `rate_limited` | Lùi thời gian theo header `Retry-After` |
| `5xx` | `server_error` | Giữ dữ liệu trong hàng đợi SQLite, thử lại ở chu kỳ sau |
