import os

bind = "0.0.0.0:8000"
workers = 2
threads = 3
worker_class = "gthread"
timeout = 20
worker_tmp_dir = "/dev/shm"
control_socket_disable = True
forwarded_allow_ips = ""
header_map = "refuse"

if os.environ.get("TTHM_SITE") == "admin" and os.environ.get("TTHM_LOCAL") != "1":
    certfile = os.environ["TTHM_ADMIN_TLS_CERT"]
    keyfile = os.environ["TTHM_ADMIN_TLS_KEY"]
