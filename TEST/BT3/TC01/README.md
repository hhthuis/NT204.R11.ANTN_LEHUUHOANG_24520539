# TC01 — Nạp file có rule hợp lệ, comment và dòng trống

## Mục đích

PDF yêu cầu: "Chỉ rule hợp lệ được đưa sang parser." Ở bước Loader, "rule hợp
lệ" nghĩa là một dòng rule thật: không phải dòng trống, không phải comment, đến
từ file đang bật và nằm trong giới hạn kích thước. Loader không kiểm tra cú pháp
Snort; rule sai cú pháp thuộc TC02, keyword ngoài phạm vi thuộc TC03.

Luồng: input/engine.toml → load_engine_config() → load_rules() → actual.json.

## Input

| File | Nội dung |
|---|---|
| input/engine.toml | Bốn file theo thứ tự: main, extra, disabled (enabled=false), missing (không tồn tại) |
| input/main.rules | Comment đầu file, dòng trống, comment thụt lề, rule bị comment, dòng chỉ có tab, rule nối ba dòng bằng `\`, `content:"#cmd"`, comment kết thúc bằng `\` ngay trước một rule thật |
| input/extra.rules | BOM UTF-8, xuống dòng CRLF, một dòng chứa byte 0xFF không phải UTF-8 |
| input/disabled.rules | Một rule (sid 1000009) trong file bị tắt |

## Kết quả mong đợi (expected.json, viết tay trước khi chạy)

| Nhóm | Mong đợi |
|---|---|
| Rule sang parser | 7 rule theo đúng thứ tự file rồi dòng: main.rules dòng 4, 8, 9, 13, 15; extra.rules dòng 1, 4 |
| Nối dòng | Rule dòng 9–11 thành một rule, giữ dòng bắt đầu 9 |
| Comment | 5 dòng comment bị bỏ, kể cả `# alert ...` (sid 1000099) và `# ... \`; rule dòng 15 không bị nuốt |
| Dòng trống | 4 dòng bị bỏ (3 ở main, gồm dòng chỉ có tab; 1 ở extra) |
| `#` trong content | `content:"#cmd"` giữ nguyên, không bị cắt như comment |
| BOM/CRLF | Rule đầu extra.rules không còn BOM hoặc `\r` |
| Byte lỗi | extra.rules dòng 2 (sid 1000007) bị bỏ với line_decode_error; dòng 4 vẫn nạp |
| File tắt | disabled.rules chỉ nằm trong files_disabled, sid 1000009 không sang parser |
| File thiếu | missing.rules → file_unreadable, nằm trong files_failed; các file khác vẫn nạp |
| Toàn vẹn | truncated=false |

Kết quả thực tế: actual.json giống hệt expected.json (so sánh toàn bộ dictionary,
gồm cả thông báo lỗi). Đường dẫn được ghi tương đối theo gốc repo.

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc01
./venv/bin/python -m pytest tests/bt3/test_tc01_rule_loading.py -v
./venv/bin/python -m pytest -q
```

Có thể dùng `--output-dir /tmp/tc01` để ghi actual.json ra ngoài repo.
result.txt: script TC01 PASS, test 1 passed, toàn bộ suite 936 passed; cả ba exit code 0.
