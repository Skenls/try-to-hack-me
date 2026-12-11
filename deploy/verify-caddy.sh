#!/bin/sh
set -eu
caddy_image=caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
web_image=${TTHM_VERIFY_IMAGE:-tthm-web:local}

public_caddy() {
    docker run --rm --network none \
        -e TTHM_PUBLIC_HOST=http://127.0.0.1:8080 -e TTHM_PUBLIC_UPSTREAM=127.0.0.1:8000 \
        -v "$(pwd)/tthm/static:/srv/tthm/static:ro" \
        -v "$(pwd)/deploy/Caddyfile:/etc/caddy/Caddyfile:ro" "$@"
}
operator_caddy() {
    docker run --rm --network none \
        -e TTHM_ADMIN_HOST=operator.example.test -e TTHM_PRIVATE_IP=127.0.0.1 \
        -e TTHM_ADMIN_UPSTREAM=admin.example.test:8000 -e TTHM_AUTH_UPSTREAM=https://identity.example.test \
        -e TTHM_GATEWAY_SECRET=fixture-only \
        -e TTHM_ADMIN_UPSTREAM_CA=/etc/ssl/certs/ca-certificates.crt \
        -v "$(pwd)/deploy/Caddyfile.admin:/etc/caddy/Caddyfile:ro" "$@"
}
for config in public_caddy operator_caddy; do
    "$config" "$caddy_image" caddy validate --config /etc/caddy/Caddyfile
    "$config" -e TTHM_TRUSTED_PROXY_CIDRS= "$caddy_image" caddy validate --config /etc/caddy/Caddyfile
    "$config" -e 'TTHM_TRUSTED_PROXY_CIDRS=192.0.2.0/24 2001:db8::/32' \
        -e TTHM_AUTH_UPSTREAM_CA=/etc/ssl/certs/ca-certificates.crt \
        "$caddy_image" caddy validate --config /etc/caddy/Caddyfile
done

proxy=$(public_caddy -d "$caddy_image" caddy run --config /etc/caddy/Caddyfile)
trap 'docker stop --timeout 1 "$proxy" >/dev/null' EXIT
docker run --rm -i --network "container:$proxy" \
    -e TTHM_LOCAL=1 -e TTHM_SECRET_KEY=fixture-only \
    -e TTHM_DB_USER=unused -e TTHM_DB_PASSWORD=fixture-only \
    "$web_image" sh -ec 'gunicorn -c deploy/gunicorn.conf.py tthm.wsgi & exec python -' <<'PY'
from http.client import HTTPConnection
from time import sleep

def post(chunks):
    connection = HTTPConnection("127.0.0.1", 8080, timeout=5)
    try:
        connection.request("POST", "/api/v1/me", iter(chunks),
                           headers={"Content-Type": "application/json"}, encode_chunked=True)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()

for _ in range(30):
    try:
        status, body = post([b"{}"])
    except ConnectionRefusedError:
        pass
    else:
        if status != 502:
            break
    sleep(0.1)
else:
    raise RuntimeError("Caddy or Gunicorn failed to start.")
assert status == 403 and b"csrf_failed" in body, (status, body)
status, body = post([b"a" * 8192, b"b" * 8192])
assert status == 403 and b"csrf_failed" in body, (status, body)
status, body = post([b"a" * 8192, b"b" * 8193])
assert status == 413, (status, body)
print("Caddy configuration and chunked request body limit passed.")
PY

load_proxy=$(public_caddy -e TTHM_PUBLIC_UPSTREAM_CONCURRENCY=2 -d "$caddy_image" caddy run --config /etc/caddy/Caddyfile)
trap 'docker stop --timeout 1 "$proxy" "$load_proxy" >/dev/null' EXIT
docker run --rm -i --network "container:$load_proxy" "$web_image" python - <<'PY'
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Queue
from threading import Event, Thread
from time import sleep

arrivals, release = Queue(), Event()

class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        arrivals.put(None)
        release.wait(5)
        self.send_response(200)
        self.end_headers()

def get(path, headers=None):
    connection = HTTPConnection("127.0.0.1", 8080, timeout=5)
    try:
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        response.read()
        return response.status, response.getheader("Retry-After")
    finally:
        connection.close()

with ThreadingHTTPServer(("127.0.0.1", 8000), Backend) as server:
    Thread(target=server.serve_forever, daemon=True).start()
    for _ in range(25):
        try:
            assert get("/static/tthm/site.css")[0] == 200
            break
        except ConnectionRefusedError:
            sleep(0.1)
    else:
        raise RuntimeError("The overload proxy did not start.")

    with ThreadPoolExecutor(2) as pool:
        active = [pool.submit(get, "/") for _ in range(2)]
        try:
            for _ in active:
                arrivals.get(timeout=3)
            assert get("/") == (503, "1")
            assert get("/static/tthm/site.css")[0] == 200
            assert get("/api/debug/config?fixture-private", {"Cookie": "fixture-private"})[0] == 404
            assert get("/api/v1/internal/export_users")[0] == 404
        finally:
            release.set()
        assert [item.result()[0] for item in active] == [200, 200]
    assert get("/")[0] == 200
    server.shutdown()
PY
logs=$(docker logs "$load_proxy" 2>&1)
printf '%s\n' "$logs" | grep -q '"event":"probe_route"'
if printf '%s\n' "$logs" | grep -q 'fixture-private'; then
    printf '%s\n' 'Canary logs include untrusted request data.' >&2
    exit 1
fi
printf '%s\n' 'Caddy concurrency cap, static service, and canary log redaction passed.'
