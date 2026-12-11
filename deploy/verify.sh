#!/bin/sh
# Run against a disposable Compose deployment with the target images built.
set -eu
image=${TTHM_VERIFY_IMAGE:-tthm-web:local}
service_image() {
    docker compose config --format json "$1" | python3 -c \
        'import json, sys; print(json.load(sys.stdin)["services"][sys.argv[1]]["image"])' "$1"
}
database_image=$(service_image db)
docker compose run --build --rm --no-deps -T verify sh -ec 'python manage.py test && python manage.py makemigrations --check --dry-run'
docker run --rm --network none --read-only \
    -e TTHM_SITE=admin -e TTHM_LOCAL=0 -e TTHM_HOST=operator.example.test \
    -e TTHM_SECRET_KEY=synthetic-admin-verification-secret-abcdefghijklmnopqrstuvwxyz \
    -e TTHM_GATEWAY_SECRET=synthetic-gateway-verification-secret-abcdefghijklmnopqrstuvwxyz \
    -e TTHM_DB_USER=unused -e TTHM_DB_PASSWORD=fixture-only -e TTHM_OPERATORS=fixture \
    -v "$(pwd)/deploy/verify-operator.py:/app/verify-operator.py:ro" \
    "$(service_image admin)" python verify-operator.py
docker run --rm --network none --read-only \
    -e TTHM_LOCAL=0 -e TTHM_HOST=maintenance.example.test \
    -e TTHM_DB_USER=unused -e TTHM_DB_PASSWORD=fixture-only \
    "$(service_image maintenance)" python manage.py check
sh deploy/verify-caddy.sh
python3 deploy/verify-release.py
uv audit --locked --no-dev --python-version 3.15 --python-platform linux
docker compose --env-file /dev/null -f deploy/sdk.compose.yaml build
python3 deploy/run-sdk.py
python3 deploy/verify-sdk.py

mkdir -p .verification/trivy-cache
scan_file=$(mktemp .verification/image.XXXXXXXX)
trap 'rm -f -- "$scan_file"' EXIT HUP INT TERM
for target in "$image" "$(service_image admin)" "$(service_image migrate)" "$(service_image maintenance)" "$database_image" tthm-sdk:isolated; do
    docker image save -o "$scan_file" "$target"
    docker run --rm \
        -v "$(pwd)/$scan_file:/scan/image.tar:ro" \
        -v "$(pwd)/.verification/trivy-cache:/root/.cache/trivy" \
        aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c \
        image --input /scan/image.tar --no-progress --scanners vuln --severity HIGH,CRITICAL --exit-code 1
done
