"""Exercise the integrity gate with synthetic assets and a controlled verifier."""
import json
import subprocess
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from unittest.mock import patch


release = run_path(str(Path(__file__).with_name("release.py")))
commit = "a" * 40
with TemporaryDirectory() as work:
    root = Path(work)
    for name in release["CONFIGS"]:
        (root / name).write_bytes(b"fixture config")
    for site in ("public", "operator"):
        (root / "static" / site).mkdir(parents=True)
        (root / "static" / site / "site.css").write_bytes(b"fixture static")
    images = {role: f"example.test/tthm/{role}@sha256:{'b' * 64}" for role in release["IMAGES"]}
    images["caddy"] = release["CADDY"]
    manifest = {"version": 1, "commit": commit, "images": images, "assets": release["assets"](root)}
    (root / release["MANIFEST"]).write_text(json.dumps(manifest))
    (root / release["BUNDLE"]).write_bytes(b"fixture bundle")

    with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "cosign")):
        try:
            release["verify"](root, commit)
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("Verifier failure accepted")

    with patch("subprocess.run") as cosign:
        assert release["verify"](root, commit) == images
        command = cosign.call_args.args[0]
        assert command[0:2] == ["cosign", "verify-blob"]
        assert command[command.index("--certificate-identity") + 1] == release["SIGNER"]
        assert command[command.index("--certificate-oidc-issuer") + 1] == release["ISSUER"]
        for path in (root / "Caddyfile", root / "static/public/site.css"):
            original = path.read_bytes()
            path.write_bytes(b"changed")
            try:
                release["verify"](root, commit)
            except ValueError as error:
                assert "inventory mismatch" in str(error)
            else:
                raise AssertionError(f"Changed file accepted: {path.name}")
            path.write_bytes(original)
        try:
            release["verify"](root, "c" * 40)
        except ValueError as error:
            assert "release commit" in str(error)
        else:
            raise AssertionError("Unexpected commit accepted")

    signed_bytes = (root / release["MANIFEST"]).read_bytes()

    def test_signature(command, **kwargs):
        if Path(command[-1]).read_bytes() != signed_bytes:
            raise subprocess.CalledProcessError(1, command[0])

    manifest["images"]["web"] = "example.test/tthm/web@sha256:" + "c" * 64
    (root / release["MANIFEST"]).write_text(json.dumps(manifest))
    with patch("subprocess.run", side_effect=test_signature):
        try:
            release["verify"](root, commit)
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("Changed OCI reference accepted")

print("Release gate rejected a failed signature check, changed assets and a different commit.")
