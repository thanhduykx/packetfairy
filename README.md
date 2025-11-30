# 🧚‍♂️ PacketFairy

**"Bẻ cong" traffic của người khác trong LAN — ARP-spoof MITM full với packet injection + content tampering, chạy trên Windows.**

Không chỉ xem (sniff) như tool MITM thông thường — PacketFairy **sửa** packet đang bay:

| Phép | Hiệu ứng | Hoạt động trên |
|---|---|---|
| 🖼️ **Meme swap** | Thay mọi ảnh HTTP của victim bằng meme của bạn | HTTP + **HTTPS** (fake-cert) |
| ⚡ **JS troll** | Chèn 1 dòng `<script>` vào trang HTML → overlay đếm ngược *"2h sáng rồi, ngủ đi em 😈"* | HTTP + **HTTPS** (fake-cert) |
| 🐌 **Throttle** | Giới hạn băng thông download của thiết bị (token bucket) | **Mọi traffic, kể cả HTTPS** |

Ngoài ra: **HTTPS MITM** — CA tự sinh (`cert_authority.py`) + mitmproxy-style proxy (explicit `CONNECT` :8443 hoặc transparent theo SNI), intercept rồi cast meme/JS y như HTTP. Cài `packetfairy/certs/ca.crt` làm Trusted Root trên victim, hoặc bấm "Proceed" khi browser cảnh báo.

Và **nhận diện thiết bị**: hostname (reverse DNS / NetBIOS / mDNS) + vendor (bảng IEEE OUI, tự tải & cache).

Dashboard web: quét LAN → chọn thiết bị → chọn phép → ✨ Apply.

## Cài đặt

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
```

Yêu cầu: **Npcap** (đã có) + chạy **với quyền Administrator** (WinDivert cần quyền kernel).

## Chạy

```powershell
# PowerShell as Administrator — từ thư mục PacketFairy
# (venv nằm ở Downloads\.venv, một cấp trên)
..\.venv\Scripts\python run.py     # dashboard ở http://localhost:8000
```

Hoặc chạy từ Downloads:

```powershell
cd C:\Users\duong.THANHDUY\Downloads
.venv\Scripts\python PacketFairy\run.py
```

Mở dashboard → **Quét LAN** → chọn thiết bị → tick phép → **Apply**.
MITM tự bật khi phép đầu tiên được cast; nút 🛑 phục hồi ARP table + tắt forwarding.

## Kiến trúc

```
packetfairy/
├── engine/
│   ├── arp_manager.py    # Quét ARP + spoof 2 chiều (victim ↔ gateway), restore khi stop
│   ├── forwarder.py      # Bật/tắt IP forwarding (netsh) — cần để Windows route traffic
│   ├── interceptor.py    # Vòng lặp WinDivert NETWORK_FORWARD: cast phép, throttle
│   ├── flow_state.py     # Kế toán seq/ACK per-flow (O-space ↔ T-space)
│   ├── https_proxy.py    # HTTPS MITM: CONNECT/SNI proxy, cast meme/js trong tunnel
│   ├── cert_authority.py # CA tự sinh + mint leaf cert per-host
│   ├── identify.py       # Hostname (PTR/NetBIOS/mDNS) + vendor (IEEE OUI)
│   ├── payloads.py       # Troll JS builder + meme loader
│   └── engine.py         # Orchestrator: state, scan, spells, lifecycle
├── web/
│   ├── app.py            # Flask API (/api/state, /api/scan, /api/spells, /api/stop)
│   └── templates/        # Dashboard dark-mode
└── assets/meme.jpg       # Meme mặc định (đổi file này = đổi meme)
```

### Cơ chế hoạt động

1. **ARP poison 2 chiều**: victim nghĩ ta là gateway, gateway nghĩ ta là victim → toàn bộ traffic victim đi qua máy ta.
2. **Bật IP forwarding** (`netsh interface ipv4 set interface X forwarding=enabled`) để Windows route packet giúp.
3. **WinDivert (layer NETWORK_FORWARD)** chặn từng packet được forward — mỗi packet thấy đúng 1 lần, không loop.
4. **Sửa payload mà không đứt kết nối**: mọi thay đổi độ dài được ghi nhận vào `FlowTable`:
   - seq packet sau đó: `T = O + Σ delta` (endpoint luôn nói O-space, ta chuyển sang T-space lúc gửi)
   - ack chiều ngược lại: map ngược T-space → O-space (`shift_ack`)
5. **Response nhiều packet** (ảnh lớn): buffer toàn bộ body → rewrite nguyên khối (tính lại `Content-Length`) → tái tiêm thành các TCP segment mới ≤1400 bytes.
6. **Throttle**: token bucket 100ms/refill; packet thiếu budget được park trong queue (giữ thứ tự) đến lượt mới gửi — TCP chỉ chậm, không đứt.

## Test

```powershell
.venv\Scripts\python -m pytest tests -q
```

15 tests: FlowTable (seq/ack shift), HTTP parser, JS injection, meme replacement (single + multi-packet), retransmit swallowing, spells validation.

## Lab demo gợi ý

1. Máy ta (chạy PacketFairy) + điện thoại/laptop khác cùng Wi-Fi.
2. Victim mở 1 trang **HTTP** (vd `http://neverssl.com`, hoặc host web HTTP cục bộ — HTTPS không sửa nội dung được).
3. Cast **Meme** → mọi ảnh trên trang victim thành meme 😄
4. Cast **JS** → trang hiện overlay troll.
5. Cast **Throttle 128 kbps** → victim xem YouTube chậm rãi kể cả qua HTTPS.

## Hạn chế đã biết

- Meme/JS trên HTTP plaintext chạy trần trừ; trên **HTTPS** cần cài CA của PacketFairy vào máy victim (hoặc chấp nhận cảnh báo cert).
- Giả định HTTP response header nằm trọn trong 1 segment (chuẩn thực tế); response `Transfer-Encoding: chunked` được bỏ qua.
- Wi-Fi captive/AP client-isolation có thể chặn ARP spoof (dùng router nhà thường thì OK).
- Windows Defender có thể hỏi xác nhận driver WinDivert lần đầu chạy.


<!-- thanhduykx-authorship -->
## Authorship & Copyright

**Thanh Duy-Steve Author** · [@thanhduykx](https://github.com/thanhduykx)

Attribution and copyright information for original contributions is available in [AUTHORSHIP.md](AUTHORSHIP.md).
