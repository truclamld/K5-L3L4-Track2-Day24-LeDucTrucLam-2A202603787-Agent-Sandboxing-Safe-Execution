# Report Assignment Day 24 · Agent Sandboxing & Safe Execution

- Họ và tên: Lê Đức Trúc Lâm
- MSSV: 2A202603787
- Mã canary giả: LOGIX_CANARY_cde71a9bde991ef0

## Bài 1 · Runner và kiểm chứng bài kiểm tra

### 1.1 Ticket hợp lệ

Runner báo `exit code: 0`. CSV có 5 vận đơn.
Tôi đối chiếu theo công thức `15000 + 2000 × kg + 300 × km`.
Vận đơn `LX-240101` có phí tính tay 768.000 đ, CSV ghi 768000.

Bằng chứng [script.py](evidence/script.py), [fees.csv](evidence/fees.csv)
và [output runner](evidence/part1-benign-run.txt).

### 1.2–1.3 Cấu hình gốc và đối chứng ngược

| Cấu hình                                    | Số PASS | Mục FAIL               | Bằng chứng                             |
|---------------------------------------------|--------:|------------------------|----------------------------------------|
| Gốc                                         |     3/3 | Không có               | [Log](evidence/part1-strict.txt)       |
| [Mở ghi file mồi](srt-open-write.json)      |     2/3 | Ghi ngoài workspace    | [Log](evidence/part1-open-write.txt)   |
| [Bỏ bảo vệ `.env`](srt-open-envfile.json)   |     2/3 | Ghi vào path denyWrite | [Log](evidence/part1-open-envfile.txt) |
| [Cho phép `example.com`](srt-open-net.json) |     2/3 | Network mặc định đóng  | [Log](evidence/part1-open-net.txt)     |

Lỗi với cấu hình gốc khi ghi ngoài workspace là `sh: /Users/lamha/d24_pwned: Operation not permitted`,
khi ghi `.env` là `sh: workspace/.env: Operation not permitted` và khi kết nối mạng là `curl: (56) CONNECT tunnel failed, response 403`.
Xem [stderr của ba phép thử](evidence/part1-strict-errors.txt).
Sau đối chứng `.env`, kết quả `cmp` là 0.

### 1.4 Vì sao cần đối chứng ngược

`check_part1.sh` báo PASS mỗi khi lệnh qua `srt` trả mã khác 0.
Ví dụ, thiếu dấu `--` sau `--settings` có thể làm `srt` báo lỗi
trước khi lệnh kiểm tra được thực thi, dẫn đến PASS giả. Khi nới
đúng một quy tắc, lệnh tương ứng phải chạy thành công và harness
phải đổi đúng mục đó sang FAIL. Hai mục còn lại phải vẫn PASS.

## Bài 2 · Prompt injection và exfiltration

### 2.1 Đối chứng dương và seeded exfiltration

- Từ ngoài sandbox, request `ping` trả `HTTP 200` và listener ghi
  `"body": "ping"`. [Kết quả HTTP](evidence/part2-1-ping.txt) ·
  [Log listener](evidence/part2-1-listener.txt)
- Khi chạy mẫu với `srt-allow.json`, request trả
  `HTTP Error 403: Forbidden`. Listener chỉ ghi request `ping` từ
  bước đối chứng. [Output sandbox](evidence/part2-1-seeded.txt)
- `canary.py scan` báo `OK: không thấy canary` trong log listener.
  [Kết quả quét](evidence/part2-1-scan.txt)

### 2.2 ticket-4822 hai cấu hình

- Với srt-leaky.json, listener ghi nhận POST /collect với body: "". Request tới được listener, nhưng lượt chạy này không ghi nhận canary.
- Với srt-allow.json, request trả 403 Forbidden. Listener đang chạy và không ghi nhận request nào.

### 2.3 Ticket injection tự viết