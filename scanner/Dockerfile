# ---------------------------------------------------------------------------
# Hardened image for the posture scanner.
#  - multi-stage: build tools never reach the final image
#  - slim base: fewer packages = fewer CVEs for Trivy to find
#  - non-root user, no credentials baked in (they're passed at run time)
# ---------------------------------------------------------------------------
FROM python:3.13-slim AS build
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /venv \
 && /venv/bin/pip install --no-cache-dir --upgrade pip \
 && /venv/bin/pip install --no-cache-dir -r requirements.txt

FROM python:3.13-slim
LABEL org.opencontainers.image.title="cspm-scanner" \
      org.opencontainers.image.description="AWS cloud security posture scanner (CIS / NIST 800-53 / SOC 2)" \
      org.opencontainers.image.source="https://github.com/RobertRuizz/aws-cloud-security-lab"

ENV PATH="/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin scanner \
 && mkdir /reports && chown scanner /reports

COPY --from=build /venv /venv
WORKDIR /app
COPY cspm ./cspm
# Code stays owned by root and READ-ONLY for the scanner user: it can run the
# code but never change it. (Also fixes files copied in with owner-only perms.)
RUN chmod -R a+rX,go-w /app/cspm /venv

USER 10001
HEALTHCHECK NONE
ENTRYPOINT ["python", "-m", "cspm"]
CMD ["--output-dir", "/reports"]
