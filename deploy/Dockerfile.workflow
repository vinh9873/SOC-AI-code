ARG PYTHON_BASE_IMAGE=python:3.12-slim@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
FROM ${PYTHON_BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/services
WORKDIR /app
RUN pip install --no-cache-dir ldap3==2.9.1
COPY services/workflow_bridge /app/services/workflow_bridge
COPY services/oncall /app/services/oncall
CMD ["python", "-m", "workflow_bridge.main"]
