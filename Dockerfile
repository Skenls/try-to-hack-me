FROM ghcr.io/astral-sh/uv:0.11.28@sha256:0f36cb9361a3346885ca3677e3767016687b5a170c1a6b88465ec14aefec90aa AS uv
FROM python:3.15.3-alpine3.24@sha256:315e3e6a49546e67c43efebfa20a946677288ac700f2361a1726d04ed202a18c AS python-base
FROM python-base AS build
WORKDIR /app
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-editable --no-install-project --no-python-downloads

FROM python-base
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
RUN apk add --no-cache 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32' \
    && /usr/local/bin/python -m pip uninstall -y pip \
    && addgroup -S app \
    && adduser -S -G app -H app \
    && install -d -o app -g app /tmp/tthm-mail /app/staticfiles
COPY --from=build /app/.venv ./.venv
COPY manage.py ./
COPY deploy/permissions.sql ./deploy/
COPY tthm ./tthm
USER app
CMD ["gunicorn", "tthm.wsgi", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "20", "--forwarded-allow-ips", ""]
