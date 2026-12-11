"""Create a private local Compose environment without echoing credentials."""
import argparse
import base64
import getpass
import hashlib
import os
import secrets
from pathlib import Path

ROLE_PASSWORDS = (
    "TTHM_LOCAL_WEB_DB_PASSWORD", "TTHM_LOCAL_ADMIN_DB_PASSWORD", "TTHM_LOCAL_MAINTENANCE_DB_PASSWORD",
)


def write_role_passwords(env, existing=()):
    for key in ROLE_PASSWORDS:
        if key not in existing:
            env.write(f"{key}={secrets.token_urlsafe(32)}\n")


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--add-db-roles", action="store_true", help="Add missing runtime passwords to an existing .env.")
if parser.parse_args().add_db_roles:
    try:
        with Path(".env").open("r+", encoding="utf-8") as env:
            existing = {line.partition("=")[0].strip() for line in env}
            if not set(ROLE_PASSWORDS).issubset(existing):
                env.write("\n")
                write_role_passwords(env, existing)
    except FileNotFoundError:
        raise SystemExit("Run without --add-db-roles to create .env.")
    raise SystemExit(0)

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
    write_role_passwords(env)
