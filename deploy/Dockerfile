ARG PYTHON_BASE_IMAGE=python:3.12-slim@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
FROM ${PYTHON_BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/libs:/app/services/platform

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --no-compile -r /app/requirements.txt \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin soc \
    && mkdir -p /state \
    && chown soc:soc /state

COPY --chown=soc:soc libs/soc_common /app/libs/soc_common
COPY --chown=soc:soc services/platform /app/services/platform
COPY --chown=soc:soc policy /app/policy
COPY --chown=soc:soc prompts /app/prompts

USER 10001:10001
EXPOSE 8080
CMD ["uvicorn", "soc_platform.main:app", "--host", "0.0.0.0", "--port", "8080"]
