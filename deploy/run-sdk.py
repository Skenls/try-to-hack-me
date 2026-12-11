"""Run the offline SDK job without passing application credentials or output."""
import argparse
import os
import subprocess
import sys
from pathlib import Path
from uuid import uuid4


def only_loopback():
    interfaces = {line.partition(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]}
    default_tunnels = {"tunl0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "sit0", "ip6tnl0", "ip6gre0"}
    for name in interfaces - {"lo"}:
        interface = Path("/sys/class/net", name)
        if (name not in default_tunnels or (interface / "device").exists()
                or int((interface / "flags").read_text(), 16) & 1):
            return False
    return "lo" in interfaces


def offline_guest():
    if sys.platform != "linux":
        raise SystemExit("SDK acceptance requires a dedicated Linux VM.")
    try:
        result = subprocess.run(["systemd-detect-virt", "--vm", "--quiet"], timeout=3)
        container = subprocess.run(["systemd-detect-virt", "--container", "--quiet"], timeout=3)
    except FileNotFoundError:
        raise SystemExit("Install systemd-detect-virt in the trusted guest image.") from None
    if result.returncode or container.returncode != 1 or not only_loopback():
        raise SystemExit("SDK acceptance requires a dedicated Linux VM with no network interfaces besides loopback.")
    shared = {"9p", "virtiofs", "vboxsf", "osxfs", "prl_fs", "fuse.sshfs", "hgfs", "fuse.vmhgfs-fuse"}
    mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    if any(line.split(" - ", 1)[1].split()[0] in shared for line in mounts):
        raise SystemExit("Remove shared host filesystems from the SDK VM.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--acceptance", action="store_true", help="Require an offline Linux VM and local Docker")
    args = parser.parse_args()
    docker = ["docker"]
    env = {key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")}
    if args.acceptance:
        offline_guest()
        docker += ["--host", "unix:///var/run/docker.sock"]
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            env.pop(key, None)
    manifest = Path(__file__).with_name("sdk.compose.yaml").resolve()
    name = f"tthm-sdk-{uuid4().hex}"
    compose = [*docker, "compose", "--env-file", "/dev/null", "-f", str(manifest)]
    try:
        subprocess.run(
            [*compose, "run", "--pull", "never", "--detach", "-T", "--name", name, "sdk"],
            env=env, stdout=subprocess.DEVNULL, check=True, timeout=15,
        )
        result = subprocess.run(
            [*docker, "wait", name], env=env, capture_output=True, text=True, check=True, timeout=5,
        )
        return int(result.stdout.strip())
    except subprocess.TimeoutExpired:
        raise SystemExit("SDK execution exceeded its deadline.") from None
    finally:
        subprocess.run([*docker, "rm", "-f", name], env=env, capture_output=True, timeout=10)


if __name__ == "__main__":
    raise SystemExit(main())
