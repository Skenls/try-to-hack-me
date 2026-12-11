FROM ghcr.io/astral-sh/uv:0.11.28@sha256:0f36cb9361a3346885ca3677e3767016687b5a170c1a6b88465ec14aefec90aa AS uv
FROM python:3.15.3-alpine3.24@sha256:315e3e6a49546e67c43efebfa20a946677288ac700f2361a1726d04ed202a18c AS base
RUN apk add --no-cache 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32' \
    && /usr/local/bin/python -m pip uninstall -y pip

FROM base AS vendor
COPY --from=uv /uv /usr/local/bin/uv
COPY wheel-lock.txt /wheels/requirements.txt
COPY wheels/ /wheels/
RUN --network=none mkdir -p /vendor \
    && if [ -s /wheels/requirements.txt ]; then \
        uv --no-config --offline --no-cache pip install --no-index --no-deps --no-build \
          --require-hashes --find-links /wheels \
          --target /vendor --requirements /wheels/requirements.txt; \
    fi

FROM base
WORKDIR /sdk
COPY --from=vendor /vendor/ /sdk/vendor/
COPY payload/ /sdk/payload/
COPY runner.py /sdk/runner.py
USER 65534:65534
ENTRYPOINT ["/usr/bin/timeout", "-k", "1", "2", "/usr/local/bin/python", "-I", "-S", "-B", "/sdk/runner.py"]
