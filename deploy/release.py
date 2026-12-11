"""Prepare a release manifest in CI, or verify and launch it on the trusted host."""
import argparse
import hashlib
import ipaddress
import json
import os
import platform
import re
import subprocess
from pathlib import Path


MANIFEST = "manifest.json"
BUNDLE = "manifest.sigstore.json"
CONFIGS = {"Caddyfile", "Caddyfile.admin", "compose.release.yaml", "egress.nft"}
IMAGES = {"web", "operator", "migrate", "maintenance", "caddy"}
CADDY = "caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
SIGNER = "https://github.com/Skenls/try-to-hack-me/.github/workflows/release.yml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
RUNTIME_SUBNET = ipaddress.IPv4Network("172.30.177.0/28")
HEX = r"[a-f0-9]"
IMAGE = re.compile(rf"[a-z0-9][a-z0-9./:_-]*@sha256:{HEX}{{64}}")


def sha256(path):
    with path.open("rb") as asset:
        return hashlib.file_digest(asset, "sha256").hexdigest()


def assets(root):
    paths = set()
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"Invalid release entry {name}.")
        if path.is_file() and name not in {MANIFEST, BUNDLE}:
            paths.add(name)
    static = paths - CONFIGS
    if (paths & CONFIGS != CONFIGS or not all(name.startswith(("static/public/", "static/operator/")) for name in static)
            or not any(name.startswith("static/public/") for name in static)
            or not any(name.startswith("static/operator/") for name in static)):
        raise ValueError("Release configurations or static assets are incomplete or unexpected.")
    return {name: sha256(root / name) for name in sorted(paths)}


def validate_images(images):
    if set(images) != IMAGES or any(not isinstance(ref, str) or not IMAGE.fullmatch(ref) for ref in images.values()):
        raise ValueError("Expected an immutable OCI digest for each release image.")
    if images["caddy"] != CADDY:
        raise ValueError("Unexpected Caddy image.")


def verify(root, commit):
    for name in (MANIFEST, BUNDLE):
        if (root / name).is_symlink() or not (root / name).is_file():
            raise ValueError(f"Missing regular release file {name}.")
    subprocess.run(["cosign", "verify-blob", "--bundle", str(root / BUNDLE),
                    "--certificate-identity", SIGNER, "--certificate-oidc-issuer", ISSUER,
                    str(root / MANIFEST)], check=True)
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    if manifest["version"] != 1 or manifest["commit"] != commit:
        raise ValueError("Manifest does not match the approved release commit.")
    validate_images(manifest["images"])
    if assets(root) != manifest["assets"]:
        raise ValueError("Release asset digest or inventory mismatch.")
    return manifest["images"]


def endpoint(name):
    try:
        address = ipaddress.IPv4Address(os.environ[name])
    except (KeyError, ValueError):
        raise ValueError(f"Set {name} to the approved IPv4 address.") from None
    if (address in RUNTIME_SUBNET or address.is_loopback or address.is_link_local or address.is_multicast
            or address.is_unspecified or int(address) == 0xffffffff):
        raise ValueError(f"Invalid address for {name}.")
    return str(address)


def launch(root, images, operation):
    if platform.system() != "Linux":
        raise ValueError("Release execution requires the trusted Linux host.")
    database = endpoint("TTHM_DB_ADDRESS")
    identity = endpoint("TTHM_AUTH_ADDRESS")
    admin_bind = ipaddress.IPv4Address(endpoint("TTHM_ADMIN_BIND"))
    public_bind = endpoint("TTHM_PUBLIC_BIND")
    if not any(admin_bind in ipaddress.IPv4Network(network) for network in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) or str(admin_bind) == public_bind:
        raise ValueError("Use a separate private address for the operator ingress.")
    operators = ipaddress.IPv4Network(os.environ["TTHM_OPERATOR_CIDR"])
    if not any(operators.subnet_of(ipaddress.IPv4Network(network)) for network in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("Set TTHM_OPERATOR_CIDR to the private operator source range.")
    runtime = Path(os.environ["TTHM_RUNTIME_CONFIG"])
    if not runtime.is_absolute() or not runtime.is_dir() or root in runtime.resolve().parents or runtime.resolve() == root:
        raise ValueError("TTHM_RUNTIME_CONFIG must be a private absolute directory outside the release.")

    env = {key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")}
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        env.pop(key, None)
    env.update({f"TTHM_IMAGE_{name.upper()}": ref for name, ref in images.items()})
    env["TTHM_RUNTIME_CONFIG"] = str(runtime.resolve())
    compose = ["docker", "--host", "unix:///var/run/docker.sock", "compose", "--env-file", "/dev/null",
               "--project-directory", str(root), "-f", str(root / "compose.release.yaml")]
    subprocess.run([*compose, "config", "--quiet"], env=env, check=True)
    rules = ((root / "egress.nft").read_text(encoding="ascii").replace("@DATABASE@", database)
             .replace("@IDENTITY@", identity).replace("@OPERATORS@", str(operators)))
    subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)
    if operation == "migrate":
        subprocess.run([*compose, "run", "--rm", "--no-deps", "--pull", "always", "-T", "migrate"], env=env, check=True)
    else:
        services = ["public", "web", "gateway", "operator", "maintenance"]
        subprocess.run([*compose, "up", "-d", "--pull", "always", "--no-build", *services], env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "verify", "up", "migrate"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("commit", help="The full commit selected by the trusted operator or CI")
    parser.add_argument("--images", type=Path, help="CI JSON mapping of application roles to OCI references")
    args = parser.parse_args()
    root = args.directory.resolve(strict=True)
    if not re.fullmatch(rf"{HEX}{{40}}", args.commit) or not root.is_dir():
        parser.error("Provide an existing release directory and the full lowercase commit SHA.")
    try:
        if args.operation == "prepare":
            if not args.images:
                parser.error("prepare requires --images.")
            images = json.loads(args.images.read_text(encoding="utf-8"))
            images["caddy"] = CADDY
            validate_images(images)
            manifest = {"version": 1, "commit": args.commit, "images": images, "assets": assets(root)}
            with (root / MANIFEST).open("x", encoding="utf-8") as target:
                json.dump(manifest, target, sort_keys=True, indent=2)
                target.write("\n")
        else:
            images = verify(root, args.commit)
            if args.operation != "verify":
                launch(root, images, args.operation)
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Release {args.operation} failed: {error}") from None


if __name__ == "__main__":
    main()
