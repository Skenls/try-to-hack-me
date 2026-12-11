"""Verify install and rejection of a synthetic wheel without a real SDK."""
import hashlib
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
from zipfile import ZipFile


repo = Path(__file__).resolve().parent.parent
image = f"tthm-sdk-wheel-verify:{uuid4().hex}"
with TemporaryDirectory() as work:
    root = Path(work)
    for name in ("Dockerfile", ".dockerignore", "runner.py"):
        shutil.copyfile(repo / "sdk" / name, root / name)
    (root / "payload").mkdir()
    (root / "payload/entry.py").write_text("from fixture_sdk import VALUE\nassert VALUE == 42\n")
    (root / "wheels").mkdir()
    wheel = root / "wheels/fixture_sdk-1.0-py3-none-any.whl"
    with ZipFile(wheel, "w") as archive:
        archive.writestr("fixture_sdk.py", "VALUE = 42\n")
        archive.writestr("fixture_sdk-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: fixture-sdk\nVersion: 1.0\n")
        archive.writestr("fixture_sdk-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        archive.writestr("fixture_sdk-1.0.dist-info/RECORD", "")

    lock = root / "wheel-lock.txt"
    lock.write_text(f"fixture-sdk==1.0 --hash=sha256:{hashlib.sha256(wheel.read_bytes()).hexdigest()}\n")
    try:
        subprocess.run(["docker", "build", "--quiet", "-t", image, work], check=True)
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only", image], check=True)
        lock.write_text(f"fixture-sdk==1.0 --hash=sha256:{'0' * 64}\n")
        rejected = subprocess.run(["docker", "build", work], capture_output=True, text=True)
        if not rejected.returncode or "hash mismatch" not in rejected.stderr.lower():
            raise RuntimeError(f"Expected a wheel hash mismatch.\n{rejected.stderr}")
    finally:
        subprocess.run(["docker", "image", "rm", image], capture_output=True)

print("SDK imported the hash-locked fixture without network and rejected the wrong hash.")
