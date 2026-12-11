"""Run the offline SDK job without passing application credentials or output."""
import subprocess
from pathlib import Path
from uuid import uuid4

manifest = Path(__file__).with_name("sdk.compose.yaml").resolve()
name = f"tthm-sdk-{uuid4().hex}"
compose = ["docker", "compose", "--env-file", "/dev/null", "-f", str(manifest)]

try:
    subprocess.run(
        [*compose, "run", "--pull", "never", "--detach", "-T", "--name", name, "sdk"],
        stdout=subprocess.DEVNULL, check=True, timeout=15,
    )
    result = subprocess.run(
        ["docker", "wait", name], capture_output=True, text=True, check=True, timeout=4,
    )
    raise SystemExit(int(result.stdout.strip()))
except subprocess.TimeoutExpired:
    raise SystemExit("SDK execution exceeded its deadline.")
finally:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=10)
