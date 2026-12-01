# Bài 4 — Task 16: Pipeline và CLI

Task này nối DetectionEvent của Bài 3 vào Alert Manager và thêm lệnh report độc
lập đọc SQLite.

## Chạy Alert pipeline

```bash
python main.py --mode alert \
  --pcap TEST/BT3/TC08/input.pcap \
  --rules TEST/BT3/TC13/input.rules \
  --alert-config config/alerts.toml \
  --output output/events.jsonl \
  --flows-output output/flows.jsonl \
  --detections-output output/detections.jsonl \
  --alerts-output output/alerts.jsonl \
  --alerts-console
```

Luồng tạo event/flow/detection như cũ, sau đó lưu Alert current state vào SQLite
và ghi change log `created`/`updated`.

## Sinh report độc lập

```bash
python main.py --mode report \
  --alert-config config/alerts.toml \
  --report-from 2026-10-26T00:00:00Z \
  --report-to 2026-10-27T00:00:00Z \
  --report-json output/security-report.json \
  --report-text output/security-report.txt
```

Có thể thêm `--report-severity`, `--report-sid`, `--report-src-ip` hoặc
`--report-dst-ip`. Report mode không cần PCAP và không chạy lại Core Engine.

## Kiểm thử

```bash
./venv/bin/python -m pytest tests/bt4/test_alert_report_cli.py -v
./venv/bin/python -m pytest -q
```

Test tích hợp dùng hai HTTP detection cùng group: change log phải là
`created → updated`, SQLite phải có một row `count=2`, report đọc lại đúng hai
event. Một test riêng xác nhận event/flow/detection output ở alert mode giống
byte-for-byte với detect mode.
