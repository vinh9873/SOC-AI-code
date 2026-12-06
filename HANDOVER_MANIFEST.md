# MÃ NGUỒN BÀN GIAO ĐỀ TÀI KHÓA LUẬN TỐT NGHIỆP — HỆ THỐNG SOC-AI

Gói mã nguồn này được trích xuất sạch từ phiên bản triển khai mới nhất của hệ thống **SIEM–SOAR tích hợp AI cục bộ (`SOC-AI`)** (bao gồm toàn bộ mã nguồn dịch vụ vi mô, chính sách OPA Rego, prompt tiến hóa `v1–v4`, pipeline Vector/ECS, luật Wazuh + Active Response, workflow Shuffle, bộ đánh giá Benchmark 1.206 ca và bộ kiểm thử tự động).

## 1. Cấu trúc thư mục bàn giao

| Thư mục / Thành phần | Số tệp | Dung lượng | Mô tả chức năng |
| :--- | :---: | :---: | :--- |
| `services` | `23` | `488.1 KB` | 5 microservice lõi tự thiết kế (`soc-api`/`soc_platform`, `workflow_bridge` + Web GUI `:8090`, `grouper`, `oncall`, `llm_threat_hunter`). |
| `libs` | `4` | `13.4 KB` | Thư viện dùng chung `soc_common` (lược đồ Pydantic, chuẩn hóa canonical JSON, ký số HMAC). |
| `policy` | `2` | `12.5 KB` | Chính sách quản trị tự chủ `OPA Rego` (`soc_action.rego`) và danh sách vùng bảo vệ `never_touch` (`data.json`). |
| `prompts` | `4` | `42.9 KB` | 4 thế hệ System Prompt phân loại cảnh báo (`triage-v1.md` → `triage-v4.md`). |
| `pipeline` | `6` | `22.4 KB` | Cấu hình chuẩn hóa log `Vector` (`vector.yaml`), lược đồ ECS (`soc_event.schema.json`), định nghĩa topic `Kafka`. |
| `wazuh` | `6` | `34.0 KB` | Tập luật phát hiện tùy biến (`local_rules.xml`), bộ giải mã (`local_decoder.xml`), cấu hình tác nhân và kịch bản cô lập điểm cuối (`soc-isolate-host.cmd/.sh`). |
| `detections` | `5` | `1.8 KB` | Luật phát hiện mẫu và bộ mẫu log kiểm chứng (`100210-ssh-auth-burst.xml`). |
| `soar` | `9` | `55.7 KB` | Các workflow `Shuffle` (`wf01`–`wf05`), hợp đồng API và kịch bản cài đặt tự động. |
| `deploy` | `43` | `414.5 KB` | Tệp `Dockerfile*`, `docker-compose.lab.yml`, cấu hình `TheHive`/`Cortex`/`Wazuh`, kịch bản khởi chạy và đóng gói. |
| `eval` | `12` | `7,781.5 KB` | Bộ khung đánh giá định lượng Gói 3 (`run_eval.py`, `generate_cases.py`, `analyze_remeasure.py`), tập `1.206` ca (`cases-bench-v1.jsonl`), `42` ca chuẩn vàng (`golden/dev.jsonl`) và `12` ca đối kháng (`injection/cases.jsonl`). |
| `tests` | `22` | `186.6 KB` | 22 bộ kiểm thử đơn vị, kiểm thử đối kháng `Prompt Injection`, kiểm thử chính sách `OPA Rego` và kiểm tra rò rỉ bí mật. |
| `tools` | `5` | `20.3 KB` | Công cụ vận hành tái sử dụng (`ai_parser_cli.py`, `ollama-vmnet8-supervisor.ps1`, cài đặt Wazuh Agent). |
| `(root)` | `12` | `30.0 KB` | Tài liệu hướng dẫn (`README.md`, `PROJECT.md`, `HUONG_DAN_TRIEN_KHAI_DOANH_NGHIEP.md`), `Makefile`, `requirements*.txt`, `.env.example`. |

**Tổng cộng:** `154` tệp mã nguồn & cấu hình (~`8.89 MB` chưa nén; **`21,044` dòng mã nguồn** Python/Rego/Shell/PowerShell).

## 2. Xử lý an toàn thông tin trước khi bàn giao
- Đã **loại bỏ hoàn toàn** tệp bí mật vận hành (`.env`, `Key/`, `deploy/thehive/config/secret.conf`, toàn bộ khóa riêng TLS `*.key`, `*-key.pem`), dữ liệu trạng thái runtime (`state/*.db`, `state/*.jsonl`), tệp sao lưu (`*.bak`) và bộ cài/tệp tạm dung lượng lớn.
- Cung cấp sẵn các tệp mẫu an toàn (`.env.example`, `soc-config.example.yaml`, `deploy/thehive/config/secret.conf.example`) để tái triển khai sạch trên môi trường mới.

## 3. Hướng dẫn chạy kiểm thử nhanh
```bash
pip install -r requirements.txt -r requirements-dev.txt
python tests/run_all_tests.py
```
