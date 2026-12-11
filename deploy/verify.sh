#!/bin/sh
# Run against a disposable Compose deployment with the target images built.
set -eu
image=${TTHM_VERIFY_IMAGE:-tthm:local}
database_image=$(docker compose config --images db)
docker compose run --rm --no-deps -T migrate sh -ec 'python manage.py test && python manage.py makemigrations --check --dry-run'
uv audit --locked --no-dev --python-version 3.15 --python-platform linux

mkdir -p .verification/trivy-cache
scan_file=$(mktemp .verification/image.XXXXXXXX)
trap 'rm -f -- "$scan_file"' EXIT HUP INT TERM
for target in "$image" "$database_image"; do
    docker image save -o "$scan_file" "$target"
    docker run --rm \
        -v "$(pwd)/$scan_file:/scan/image.tar:ro" \
        -v "$(pwd)/.verification/trivy-cache:/root/.cache/trivy" \
        aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c \
        image --input /scan/image.tar --no-progress --scanners vuln --severity HIGH,CRITICAL --exit-code 1
done
