# Bài 3 — Giai đoạn 2, Task 03: Engine config và Rule Loader

Mã: [ids/engine/config.py](../../../ids/engine/config.py),
[ids/engine/loader.py](../../../ids/engine/loader.py), cấu hình mặc định
[config/engine.toml](../../../config/engine.toml) và
[rules/local.rules](../../../rules/local.rules) (chưa có rule; thêm dần theo task).
Chưa có parser/validator nên loader **không** quyết định rule đúng cú pháp.

41 kiểm thử trong tests/bt3/test_engine_config.py và tests/bt3/test_loader.py:

| Nhóm | Nội dung kiểm tra |
|---|---|
| Config | Default file, path tương đối theo thư mục config, giữ thứ tự file, disabled_sids, limits; từ chối key lạ, bool thay int, sid ≤ 0, enabled không phải bool, TOML lỗi |
| Comment/dòng trống | `#` đầu dòng (kể cả thụt lề) và rule bị comment bị bỏ; `content:"#"` giữ nguyên; include/var vẫn chuyển cho parser |
| Nối dòng | `\` cuối dòng nối với dòng sau, giữ số dòng bắt đầu; comment kết thúc bằng `\` không nuốt rule kế tiếp; dòng trống/comment/EOF/dòng lỗi UTF-8 giữa chừng → unterminated_continuation |
| Encoding | BOM UTF-8 và CRLF; dòng không phải UTF-8 bị bỏ kèm line_decode_error, dòng sau vẫn nạp |
| File | Giữ thứ tự cấu hình; file tắt, thiếu, là thư mục, quá lớn không làm dừng file khác; trùng path/symlink chỉ nạp một lần |
| Giới hạn | Đọc tối đa max_file_bytes+1; file bằng giới hạn vẫn nạp; rule quá dài bị bỏ; vượt max_rules → truncated=true và rule_limit_reached |

Loại issue: file_unreadable, file_too_large, duplicate_file, line_decode_error,
unterminated_continuation, rule_too_long, rule_limit_reached. Issue có
code/message/source_file/source_line giống dạng reason của parser sau này.

Disable từng rule bằng disabled_sids mới được đọc và validate trong config;
repository ở Task 06 mới áp dụng, nên yêu cầu bật/tắt rule chưa hoàn tất.

```bash
./venv/bin/python -m pytest tests/bt3/test_engine_config.py tests/bt3/test_loader.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 41 passed; toàn bộ suite 935 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC01.
