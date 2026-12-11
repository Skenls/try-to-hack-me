FROM postgres:19.0-alpine3.24@sha256:49d9f0e13889c07cc04f112a627f3a8804eaf61a01048f646de94e54eca54a04

# Preserve the stock entrypoint's privilege drop using Alpine's su-exec.
RUN apk add --no-cache 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32' su-exec \
    && sed -i 's/exec gosu postgres /exec su-exec postgres /' /usr/local/bin/docker-entrypoint.sh \
    && grep -q 'exec su-exec postgres ' /usr/local/bin/docker-entrypoint.sh \
    && rm /usr/local/bin/gosu
