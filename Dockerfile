FROM ghcr.io/astral-sh/uv:0.11.28@sha256:0f36cb9361a3346885ca3677e3767016687b5a170c1a6b88465ec14aefec90aa AS uv
FROM python:3.15.3-alpine3.24@sha256:315e3e6a49546e67c43efebfa20a946677288ac700f2361a1726d04ed202a18c AS python-base
FROM python-base AS build
WORKDIR /app
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-editable --no-install-project --no-python-downloads --no-build

FROM python-base AS runtime
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
RUN apk add --no-cache 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32' \
    && /usr/local/bin/python -m pip uninstall -y pip \
    && addgroup -S app \
    && adduser -S -G app -H app \
    && install -d -m 0755 /app/staticfiles
COPY --from=build /app/.venv ./.venv
COPY manage.py ./
COPY deploy/gunicorn.conf.py ./deploy/
COPY tthm/__init__.py tthm/settings.py tthm/apps.py tthm/models.py tthm/middleware.py tthm/wsgi.py tthm/feed.py tthm/local_urls.py tthm/worker_urls.py ./tthm/
COPY tthm/templates/board/error.html ./tthm/templates/board/
COPY tthm/static/tthm/site.css tthm/static/tthm/icon.png ./tthm/static/tthm/
COPY tthm/static/tthm/fonts/anton.woff2 tthm/static/tthm/fonts/jetbrains-cyrillic.woff2 tthm/static/tthm/fonts/jetbrains-latin.woff2 tthm/static/tthm/fonts/anton-OFL.txt tthm/static/tthm/fonts/jetbrains-OFL.txt ./tthm/static/tthm/fonts/
USER app
CMD ["gunicorn", "-c", "deploy/gunicorn.conf.py", "tthm.wsgi"]

FROM runtime AS web
ENV TTHM_SITE=web
COPY tthm/accounts.py tthm/views.py tthm/urls.py tthm/csp_reports.py ./tthm/
COPY tthm/templates/allauth ./tthm/templates/allauth/
COPY tthm/templates/board/base.html tthm/templates/board/home.html tthm/templates/board/posts.html tthm/templates/board/rules.html tthm/templates/board/ranking.html tthm/templates/board/about.html tthm/templates/board/account.html ./tthm/templates/board/

FROM runtime AS operator
ENV TTHM_SITE=admin
COPY tthm/admin_urls.py tthm/operator.py tthm/operator_sessions.py ./tthm/
COPY tthm/templates/board/operator*.html ./tthm/templates/board/

FROM runtime AS maintenance
ENV TTHM_SITE=maintenance
COPY tthm/operator_sessions.py ./tthm/
COPY tthm/management/__init__.py ./tthm/management/
COPY tthm/management/commands/__init__.py tthm/management/commands/purge_expired.py ./tthm/management/commands/
CMD ["python", "manage.py", "purge_expired"]

FROM runtime AS migrate
ENV TTHM_SITE=migrate
COPY tthm/migrations ./tthm/migrations
COPY deploy/permissions.sql deploy/maintenance-permissions.sql deploy/response-permissions.sql ./deploy/
COPY tthm/management/__init__.py ./tthm/management/
COPY tthm/management/commands/__init__.py tthm/management/commands/provision_local_db.py ./tthm/management/commands/
CMD ["python", "manage.py", "migrate", "--noinput"]

FROM web AS verify
COPY tthm/tests.py tthm/admin_urls.py tthm/operator.py tthm/operator_sessions.py ./tthm/
COPY tthm/templates/board/operator*.html ./tthm/templates/board/
COPY tthm/migrations ./tthm/migrations
COPY tthm/management ./tthm/management/
COPY deploy/permissions.sql deploy/maintenance-permissions.sql deploy/response-permissions.sql ./deploy/

FROM web
