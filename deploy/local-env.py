"""Create a private local Compose environment without echoing credentials."""
import base64
import getpass
import hashlib
import os
import secrets

password = getpass.getpass("Local operator password (15–128 characters, empty disables): ")
if password and not 15 <= len(password) <= 128:
    raise SystemExit("Use 15–128 characters.")
salt = secrets.token_hex(16)
iterations = 1_200_000
digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iterations)
password_hash = f"pbkdf2_sha256${iterations}${salt}${base64.b64encode(digest).decode()}" if password else ""
try:
    descriptor = os.open(".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
except FileExistsError:
    raise SystemExit(".env already exists.")
with os.fdopen(descriptor, "w") as env:
    env.write(f"TTHM_LOCAL_DB_PASSWORD={secrets.token_urlsafe(32)}\n")
    env.write(f"TTHM_LOCAL_WEB_KEY={secrets.token_urlsafe(48)}\n")
    env.write(f"TTHM_LOCAL_ADMIN_KEY={secrets.token_urlsafe(48)}\n")
    env.write(f"TTHM_LOCAL_OPERATOR_PASSWORD_HASH='{password_hash}'\n")
