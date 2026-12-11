FROM python:3.15.3-alpine3.24@sha256:315e3e6a49546e67c43efebfa20a946677288ac700f2361a1726d04ed202a18c
RUN apk add --no-cache 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32' \
    && /usr/local/bin/python -m pip uninstall -y pip
WORKDIR /sdk
COPY payload/ /sdk/
USER 65534:65534
ENTRYPOINT ["/usr/bin/timeout", "-k", "1", "2", "/usr/local/bin/python", "-I", "-S", "-B", "/sdk/entry.py"]
