# Chứng chỉ CA cho Active Directory LDAPS

Đặt tệp chứng chỉ Root CA công khai (định dạng PEM, ví dụ `enterprise-ad-root-ca.pem`) của máy chủ Active Directory doanh nghiệp vào thư mục này (`deploy/ldap/certs/`) và vào `deploy/cortex-analyzers/ldap-query/` trước khi khởi chạy stack.

Sau đó cập nhật lại tên tệp và địa chỉ Domain Controller trong `deploy/docker-compose.lab.yml` (dịch vụ `workflow-bridge`, biến `SOC_LDAP_HOST`, `SOC_LDAP_CA_FILE`, `volumes`, `extra_hosts`) và `soc-config.yaml`.

> **Lưu ý an ninh:** Chứng chỉ mẫu của môi trường Lab (`soc-lab-ldaps-ca.pem`) đã được gỡ bỏ khỏi gói triển khai này.
