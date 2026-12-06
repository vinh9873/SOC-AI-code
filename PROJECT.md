# Project: SIEM / SOAR Tích Hợp AI Trên 9 Máy Ảo (Mục Tiêu 2 Đến 8)

## Architecture
- **Môi trường lab**: 9 máy ảo VMware Workstation Pro trên Windows host:
  - `pfSense` (`192.168.100.128` WAN / `10.10.x.1` gateways): Routing, NAT, Firewall, Packet Capture.
  - `ITAdmin` (`10.10.10.10`): Quản trị Windows, Wazuh agent, Edge browser cho dashboard.
  - `DC Server` (`10.10.20.10`): Windows Server AD DS, LDAPS (port 636), Wazuh agent.
  - `Database Server` (`10.10.20.20`): Linux dataserver, Wazuh agent, auditd/syslog.
  - `Client` (`10.10.30.50`): Windows 10 x64, Wazuh agent, kịch bản người dùng A2.
  - `Internal Attack` (`10.10.30.100`): Kali Linux nội bộ trong LAN.
  - `SOC-VM-0` (`10.10.40.20`): Ubuntu 24.04, Docker stack (Kafka, OpenSearch, Wazuh Manager/Indexer/Dashboard, TheHive, Cortex, Shuffle, OPA, SOC API, Workflow Bridge, Oncall Notifier, Grouper).
  - `Web Server` (`10.10.50.10`): Ubuntu Linux, Nginx (port 80 reverse proxy), Docker DVWA (`172.17.0.2:8080`), Wazuh agent.
  - `External Attack` (`192.168.100.131`): Kali Linux phía WAN (VMnet8).
  - `Windows Host` (`192.168.100.1`): Host hypervisor, Ollama LLM service (`192.168.100.1:11435`, model `qwen3:8b`).

- **Luồng dữ liệu & Tích hợp**:
  `OS Endpoints / Workloads` -> `Wazuh Agent / Syslog / Auditd / AccessLog` -> `Wazuh Manager / Archive` -> `Vector` -> `Kafka (topic alerts.normalized)` -> `Grouper` -> `Shuffle WF-01 / SOC API` -> `LLM Triage (qwen3:8b) + OPA Policy` -> `TheHive Case / Tasks / LDAPS Review (WF-02) / Execution (WF-03) / Critical Alerts (WF-05)`.

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| F1 | VM Safety Snapshots | Tự động tạo snapshot an toàn hypervisor qua `vmrun` cho pfSense, Web Server, SOC, External Attack | M1-A | R2, Survey E1 |
| F2 | pfSense config.xml Backup | Xuất file cấu hình `config.xml` pfSense qua authenticated web GUI `/diag_backup.php` từ SOC | M1-B | R1 B1, Obj 2, Survey E1 |
| F3 | Web Server Nginx & Docker Backup | Đóng gói `/etc/nginx` và cấu hình `docker inspect dvwa` trên Web Server | M1-B | R1 B1, Obj 2, Survey E1 |
| F4 | SOC State & Workflow Volume Backup | Đóng gói `/opt/soc-ai/state/` và named volumes `soc-ai_workflow_state`, `soc-ai_oncall_state` | M1-B | R1 B1, Obj 2, Survey E1 |
| F5 | WAN DVWA Rejection Root-Cause Analysis | Kiểm tra và xử lý "Block private networks" (`blockpriv`) và WAN block rule `opt5:0` vs NAT rule `opt5:2` | M1-C | R1 B2, Obj 3, Survey E1 |
| F6 | WAN DVWA Packet Capture & Verification | Bắt gói tin đồng thời trên pfSense WAN `em0` và DMZ `em5` khi External Attack Kali (`.131`) gửi request | M1-C | R1 B2, Obj 3, Survey E1 |
| F7 | Web DVWA Restart Policy Hardening | Thiết lập `restart: unless-stopped` cho DVWA container qua `docker update` và xác minh tính bền bỉ | M1-D | R1 B3, Obj 4, Survey E1 |
| F8 | Windows Host Ollama Persistence | Cấu hình tiến trình Ollama lắng nghe `192.168.100.1:11435` tự động khởi chạy và giám sát qua Windows Task Scheduler | M1-D | R1 B3, Obj 4, Survey E1 |
| F9 | SOC Local AI Generation Verification | Gửi truy vấn HTTP POST trực tiếp tới `http://192.168.100.1:11435/api/generate` từ SOC, xác minh phản hồi thực từ `qwen3:8b` | M1-D | R1 B3, Obj 4, Survey E1 |
| F10 | SOC Automation Package Deployment | Triển khai gói `dist/soc-automation-20261112.tar` qua script `tools/soc_deploy_automation_20261112.sh` trên SOC-VM-0 | M2 | R3, Obj 5, Survey E2 |
| F11 | SOC Automation Health & Lag Verification | Xác minh 3 container mới `running|0`, health `/healthz` HTTP 200, Kafka lag = 0, callback và retry | M2 | R3, Obj 5, Survey E2 |
| F12 | Scenario A1 Multi-Source Latency & UI Evidence | Bơm telemetry marker 5 nguồn với `RUN_ID`, đo độ trễ (< 30s) trên 3 tầng, chụp ảnh dashboard thật | M3 | R4, Obj 6, Survey E3 |
| F13 | Scenario A2 Noise Baseline & Benign AI Triage | Thực thi chuỗi 3 failed + 1 success + web browse; chuẩn hóa event ID sanitization & prompt để AI ra verdict `benign` + `evidence_ids` | M3 | R4, Obj 7, Survey E3 |
| F14 | SOAR Workflow & Observables Reconciliation | Đối chiếu 4 workflow Shuffle (WF-01/02/03/05), TheHive cases, và 4 analyzer Cortex | M4 | R5, Obj 8, Survey E3 |
| F15 | SOC Containment & Rollback Verification | Thử nghiệm can thiệp blocklist nội bộ `/state/blocklist.txt` và xác minh quy trình hoàn tác khớp SHA256 | M4 | R5, Obj 8, Survey E3 |
| F16 | Comprehensive Documentation | Lập tài liệu tổng hợp toàn diện trong `docs/` ghi nhận toàn bộ ma trận, chẩn đoán, log và kết quả nghiệm thu | M5 | R6 |

## Milestones & Dependency Matrix

| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | Parallel Foundation Track | Gồm 4 nhánh song song: M1-A (Snapshots: F1), M1-B (Backups: F2, F3, F4), M1-C (WAN DVWA Diag: F5, F6), M1-D (Service Hardening: F7, F8, F9) | None | DONE |
| M2 | SOC Automation Deployment & Health Verification | Triển khai `dist/soc-automation-20261112.tar` bằng `tools/soc_deploy_automation_20261112.sh`, kiểm tra health, Kafka lag, retry (F10, F11) | M1-A, M1-B, M1-D | DONE |
| M3 | Attack Scenarios & AI Detection Audit | Chạy lại Kịch bản A1 trên 5 nguồn đo độ trễ <30s + chụp ảnh dashboard; Chạy lại Kịch bản A2 kiểm chứng verdict `benign` + `evidence_ids` từ `qwen3:8b` (F12, F13) | M2 | DONE |
| M4 | SOAR Workflow & Rollback Audit | Đối chiếu 4 workflow Shuffle, TheHive case, Cortex observables; Kiểm tra can thiệp blocklist nội bộ SOC và hoàn tác sạch (F14, F15) | M2, M3 | DONE (Lab Pass — Chu kỳ reboot/suspend-resume host: NOT TESTED/BLOCKED theo ràng buộc an toàn) |
| M5 | Final Report Synthesis & Documentation | Lập báo cáo tổng hợp Markdown chi tiết trong `docs/` (F16) | M1, M2, M3, M4 | DONE (`docs/m5-final-assessment-20261113.md`, `docs/gate-m4-final-decision-20261113.md`, `docs/bien-ban-ban-giao-20261113.md`) |

Trạng thái M4/M5 hiện hành được ghi nhận đầy đủ trong `docs/gate-m4-final-decision-20261113.md`, `docs/m5-final-assessment-20261113.md` và `docs/bien-ban-ban-giao-20261113.md` (cập nhật cho `docs/gate-m4-reassessment-20261113.md` và `docs/m5-postrepair-reassessment-20261113.md`).

## Interface Contracts
### pfSense GUI/API ↔ SOC / ITAdmin
- Protocol: HTTPS
- URL: `https://10.10.40.1` (từ SOC) hoặc `https://10.10.10.1` (từ ITAdmin)
- Authentication: Session cookie via `POST /` with `__csrf_magic`, `usernamefld`, `passwordfld`
- Backup Download: `POST /diag_backup.php` with `donotbackuprrd=yes`, returns XML content

### External Attack Kali ↔ pfSense WAN ↔ Web Server DMZ
- Port Forwarding: `WAN (192.168.100.128:80)` -> `Web Server (10.10.50.10:80)`
- Target Application: DVWA login page `http://192.168.100.128/login.php` -> HTTP 200 (hoặc 302 redirect)

### SOC-VM-0 ↔ Windows Host Ollama
- Protocol: HTTP REST API
- Endpoint: `http://192.168.100.1:11435/api/generate` and `http://192.168.100.1:11435/v1/chat/completions`
- Model: `qwen3:8b`
- Security: Windows Firewall Allow Inbound rule on TCP 11435 restricted to RemoteAddress `192.168.100.128` (pfSense WAN)

### SOC Automation Stack Internal Contracts
- `Workflow Bridge`: listens on `http://172.17.0.1:8090/healthz`, endpoints `/v1/outcomes`, `/v1/approvals`
- `Oncall Notifier`: consumes SQLite `/state/oncall.db`, webhooks Shuffle WF-05, polls Bridge `/v1/outcomes?kind=critical`
- `Grouper`: consumes Kafka `alerts.normalized` (group `soc-grouper-v1`), calls SOC API `/v1/triage` or Shuffle WF-01

## Code Layout
- `tools/`: Chứa các script điều phối, automation, chẩn đoán mạng, và probe.
- `docs/`: Chứa báo cáo nghiệm thu, tài liệu kỹ thuật, và các tệp bằng chứng kiểm toán (`.log`, `.json`, `.png`).
- `dist/`: Chứa gói phân phối tự động hóa `soc-automation-20261112.tar`.
- `services/`: Mã nguồn dịch vụ SOC (grouper, oncall, workflow_bridge, platform).
- `deploy/`: Cấu hình Docker Compose và Dockerfile.
- `soar/`: Định nghĩa workflow Shuffle và hợp đồng tích hợp.
- `.agents/teamwork/`: Metadata điều phối của hệ thống Teamwork (không chứa source code).
