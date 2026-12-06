# Hướng Dẫn Triển Khai Gói `SOC_AI` Lên Mạng Doanh Nghiệp

Thư mục này chứa **toàn bộ các tệp sản xuất (production-ready)** cần thiết của hệ thống **AI-Integrated SIEM & SOAR (`soc-ai`)**, đã được lọc sạch 100% khóa bí mật Lab, chứng chỉ TLS cũ, dữ liệu kiểm thử và tệp rác.

---

## 1. Cấu trúc Thư mục Gói Triển Khai

| Thư mục / Tệp | Đích triển khai | Vai trò trong doanh nghiệp |
| :--- | :--- | :--- |
| `soc-config.example.yaml` | Máy chủ SOC (`/opt/soc-ai/soc-config.yaml`) | Tệp cấu hình tập trung duy nhất (khai báo LLM, dải mạng bảo vệ, pfSense, AD LDAPS, Email/Telegram, ngưỡng AI). |
| `.env.example`, `.dockerignore` | Máy chủ SOC (`/opt/soc-ai/`) | Mẫu biến môi trường và bộ lọc ngữ cảnh Docker build. |
| `requirements*.txt` | Máy chủ SOC (`/opt/soc-ai/`) | Thư viện Python cho container `soc-api` và `grouper`. |
| `deploy/` | Máy chủ SOC (`/opt/soc-ai/deploy/`) | Dockerfiles, Docker Compose, `init-env-linux.py`, `apply_config.py`, systemd giữ cầu mạng `docker0`, cấu hình Wazuh/TheHive/Cortex. |
| `libs/soc_common/` | Máy chủ SOC (`/opt/soc-ai/libs/soc_common/`) | Schema dữ liệu chuẩn, chữ ký mật mã đề xuất hành động (HMAC/Ed25519). |
| `services/platform/` | Máy chủ SOC (`/opt/soc-ai/services/platform/`) | Dịch vụ lõi `soc-api` (`:8080`): Sanitizer, Inline Semantic Parser, 3-Tier LLM Triage, RBA, Validation Rails, Executor & Hybrid Backends. |
| `services/grouper/` | Máy chủ SOC (`/opt/soc-ai/services/grouper/`) | Dịch vụ gom nhóm cảnh báo đa luồng từ Kafka (`alert.groups`). |
| `services/workflow_bridge/` | Máy chủ SOC (`/opt/soc-ai/services/workflow_bridge/`) | Cầu nối SOAR Shuffle/TheHive/Cortex & Giao diện Web phê duyệt **SOC-AI Triage & Approval Center** (`:8090`, đăng nhập AD LDAPS). |
| `services/oncall/` | Máy chủ SOC (`/opt/soc-ai/services/oncall/`) | Cảnh báo khẩn cấp dự phòng **Dead-Man's-Switch** khi `soc-api` gián đoạn. |
| `prompts/` | Máy chủ SOC (`/opt/soc-ai/prompts/`) | System Prompt chuẩn cho LLM (`triage-v4.md`). |
| `policy/` | Máy chủ SOC (`/opt/soc-ai/policy/`) | Chính sách OPA Rego (`soc_action.rego`) & danh sách bảo vệ tài sản (`data.json`). |
| `pipeline/` | Máy chủ SOC (`/opt/soc-ai/pipeline/`) | Cấu hình Vector chuẩn hóa ECS 8.17 (`vector.yaml`), lược đồ ECS và danh sách Kafka topics. |
| `soar/shuffle/` | Máy chủ SOC (`/opt/soc-ai/soar/shuffle/`) | Bộ 4 Workflow JSON (`WF-01`, `WF-02`, `WF-03`, `WF-05`) và script tự động nạp vào Shuffle. |
| `wazuh/local_decoder.xml` | Wazuh Manager (`/var/ossec/etc/decoders/`) | Bộ giải mã PCRE2 cho log tường lửa pfSense & Suricata IDS. |
| `wazuh/local_rules.xml` | Wazuh Manager (`/var/ossec/etc/rules/`) | Bộ luật phát hiện tấn công tùy chỉnh (Web/SSH/Windows Brute-force, Spraying, SQLi/CMDi, Port-scan, DMZ Pivot, Agent Tamper, lọc nhiễu Sysmon). |
| `wazuh/agent.conf` | Wazuh Manager (`/var/ossec/etc/shared/default/`) | Cấu hình tập trung thu thập kênh Windows Sysmon, PowerShell, TaskScheduler, RDP, Firewall, AD/DNS/SMB. |
| `wazuh/active-response/` | Các máy trạm / máy chủ Endpoint | Script cô lập mạng 2 chiều giữ kênh quản trị Wazuh: `soc-isolate-host.sh` (Linux) & `soc-isolate-host.cmd` (Windows). |
| `state/host_inventory.example.json` | Volume `soc_state` (`/state/host_inventory.json`) | Bảng ánh xạ tên máy sang IP thực của doanh nghiệp cho cơ chế cô lập dự phòng qua tường lửa. |
| `tools/` | Máy chủ SOC / GPU Server | `ai_parser_cli.py` (tự sinh & kiểm thử Wazuh XML Decoder bằng AI) và `ollama-vmnet8-supervisor.ps1` (giám sát tiến trình Ollama trên Windows GPU Host). |

---

## 2. Quy Trình Cài Đặt Nhanh Trên Mạng Doanh Nghiệp

### Bước 1: Chuẩn bị Máy chủ Trung tâm SOC (`/opt/soc-ai`)
1. Sao chép toàn bộ thư mục này lên máy chủ Linux (Ubuntu 22.04/24.04 LTS, tối thiểu 16 vCPU / 32–48 GB RAM) tại đường dẫn `/opt/soc-ai`.
2. Cài đặt Docker Engine & Compose v2 + dịch vụ bảo vệ cầu mạng `docker0`:
   ```bash
   cd /opt/soc-ai
   sudo bash deploy/install-docker-ubuntu.sh
   sudo bash deploy/install-bridge-guard-linux.sh
   ```
3. Sinh khóa bí mật gốc (`.env` và `deploy/thehive/config/secret.conf`) mới hoàn toàn cho doanh nghiệp:
   ```bash
   python3 deploy/init-env-linux.py
   ```
4. Tạo các tệp thông tin xác thực dịch vụ ngoài trên Host (`chmod 600`):
   - `/root/soc-ai-credentials/thehive-service-key.txt` (điền API key sau khi tạo tài khoản service trên TheHive).
   - `/root/soc-ai-credentials/gmail-app-password.txt` (điền App Password SMTP để nhận cảnh báo email).
   - Đặt chứng chỉ Root CA công khai của Active Directory vào `deploy/ldap/certs/` và cập nhật lại `SOC_LDAP_HOST`, `SOC_LDAP_CA_FILE`, `extra_hosts` của dịch vụ `workflow-bridge` trong `deploy/docker-compose.lab.yml`.

### Bước 2: Áp dụng Cấu hình Tập trung Doanh nghiệp (`soc-config.yaml`)
1. Sao chép `cp soc-config.example.yaml soc-config.yaml` và chỉnh sửa các thông số thực tế của doanh nghiệp:
   - URL & tên model máy chủ LLM nội bộ (`llm.base_url`, `llm.model`).
   - Dải mạng trọng yếu, tên máy chủ trọng yếu (DC, DB, Firewall, SOC) và tài khoản quản trị trong mục `protected_assets` (OPA sẽ khóa cứng, không bao giờ tự động chặn/cô lập các tài sản này).
   - Địa chỉ tường lửa pfSense, tên alias `SOAR_Blocklist` và tài khoản quản trị.
   - Quy hoạch lại các dải IP Lab đang khai báo mẫu trong `wazuh/local_rules.xml` (các rule `100316`, `100324`, `100325`) cho khớp với VLAN DMZ / Server / User của doanh nghiệp.
2. Kiểm tra hợp lệ và áp dụng cấu hình tự động sang `.env`, `policy/data.json`, `/state/.pfsense_auth.json`:
   ```bash
   sudo python3 deploy/apply_config.py --check
   sudo python3 deploy/apply_config.py --deploy
   ```

### Bước 3: Nạp Luật SIEM Wazuh & Cấu hình Shuffle SOAR
1. Khởi chạy toàn bộ stack (nếu chưa chạy qua `--deploy`):
   ```bash
   sudo bash deploy/system-up-linux.sh -Profile full
   ```
2. Chép `wazuh/local_decoder.xml`, `wazuh/local_rules.xml`, `wazuh/agent.conf` vào container `soc-ai-wazuh.manager-1` (bật `<logall_json>yes</logall_json>` và khối `<remote>` UDP `514` theo mẫu `wazuh/ossec-manager-syslog.xml`), đặt quyền `wazuh:wazuh` (`chmod 660`) và khởi động lại `wazuh.manager`.
3. Cài đặt tự động 4 quy trình SOAR (`WF-01`, `WF-02`, `WF-03`, `WF-05`) và Webhook vào Shuffle:
   ```bash
   python3 soar/shuffle/install_workflows.py
   python3 soar/shuffle/install_hooks.py
   ```

### Bước 4: Triển khai Tác nhân Điểm cuối (Endpoints) & Tường lửa
1. **Trên Linux Endpoints:** Cài Wazuh Agent kết nối về Wazuh Manager (`1514/1515`), chép `wazuh/active-response/soc-isolate-host.sh` vào `/var/ossec/active-response/bin/` (`chown root:wazuh`, `chmod 750`), bật `wazuh_command.remote_commands=1` trong `/var/ossec/etc/local_internal_options.conf`.
2. **Trên Windows Endpoints / Servers:** Cài Wazuh Agent + **Sysmon**, chép `wazuh/active-response/soc-isolate-host.cmd` vào `C:\Program Files (x86)\ossec-agent\active-response\bin\`, bật `wazuh_command.remote_commands=1` trong `local_internal_options.conf`.
3. **Trên Tường lửa pfSense:** Tạo Alias `SOAR_Blocklist`, đặt Rule `Block Drop Quick` sử dụng alias này lên trên cùng các interface WAN/VLAN (tắt log trên rule chặn lặp này), bật Suricata IDS và đẩy Remote Syslog (`UDP 514`) về IP của Wazuh Manager.
