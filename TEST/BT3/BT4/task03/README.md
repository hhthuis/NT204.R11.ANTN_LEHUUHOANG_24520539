# Bài 4 — Task 03: Validation và normalization

Task này thêm `validate_detection()` để nhận `DetectionEvent` từ Bài 3 và trả:

- `valid` cùng `NormalizedDetection`; hoặc
- `rejected` cùng danh sách `ValidationIssue` có field/code/message.

Các kiểm tra bao gồm timestamp, SID, revision, message, endpoint, protocol,
application protocol, match status, optional priority/classtype/flow/packet ID.
Timestamp, IP, protocol và text được chuẩn hóa mà không sửa event đầu vào.

Lệnh kiểm tra:

```bash
./venv/bin/python -m pytest tests/bt4/test_validation.py -v
./venv/bin/python -m pytest -q
```

Đây là phần chuẩn bị cho TC01/TC03. Alert Manager chưa được xây dựng nên Task 03
chưa được ghi nhận là hoàn thành test tích hợp bắt buộc nào.
