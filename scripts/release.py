"""Build both source archives from reviewed Git objects, never from runtime files."""
import hashlib
import io
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DEST = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT / "dist"
ALLOW = re.compile(
    r"(?:\.dockerignore|\.gitignore|\.env\.example|LICENSE|README\.md|SECURITY\.md|"
    r"Makefile|Dockerfile|docker-compose\.yml|pyproject\.toml|requirements(?:-dev)?\.txt|"
    r"adgate/(?:web/|proxy/)?[a-z_0-9]+\.py|adgate/web/static/(?:app\.(?:css|js)|index\.html|portal\.(?:html|js))|"
    r"client/adgate_client\.py|deploy/(?:adgate(?:-dns)?\.service|frps\.toml\.example)|"
    r"scripts/(?:egress\.py|export_dns\.py|release\.py|package_release\.sh|openvpn-firewall\.sh|"
    r"install_(?:frpc|service|openvpn_service)\.sh)|tests/(?:test_[a-z_0-9]+\.py|egress-net\.sh))"
)
DENY = re.compile(
    r"-----BEGIN [^-]*(?:PRIVATE KEY|CERTIFICATE|OpenVPN Static key)|"
    r"\b(?:gh[pousr]_|github_pat_|glpat-|AKIA)[A-Za-z0-9_-]{14,}|"
    r"(?<!\d)1[3-9]\d{9}(?!\d)|/(?:home|Users)/[A-Za-z0-9_.-]+/|"
    r'(?im:^\s*(?:ADGATE_ADMIN_PASSWORD|ADGATE_FRP_TOKEN|auth\.token|bind_password)\s*=\s*["\x27]?(?!\{\{)[a-zA-Z0-9_+/.-]{8,})'
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def main():
    if len(sys.argv) > 2:
        raise SystemExit("usage: sh scripts/package_release.sh [output-directory]")
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("Commit reviewed changes before packaging.")
    commit = git("rev-parse", "HEAD").decode().strip()
    snapshot = git("archive", "--format=tar", commit)
    with tarfile.open(fileobj=io.BytesIO(snapshot)) as archive:
        for member in archive:
            if member.isdir():
                continue
            if not member.isfile() or not ALLOW.fullmatch(member.name):
                raise SystemExit("Unexpected path: " + member.name)
            content = archive.extractfile(member).read().decode("utf-8")
            if "\x00" in content or DENY.search(content):
                raise SystemExit("Check sensitive content in " + member.name)
    version = re.search(r'^version = "([0-9.]+)"', git("show", commit + ":pyproject.toml").decode(), re.M)[1]
    base = "adgate-" + version
    DEST.mkdir(parents=True, exist_ok=True)
    sums = []
    with tempfile.TemporaryDirectory(dir=DEST) as stage:
        for fmt in ("tar.gz", "zip"):
            name = base + "." + fmt
            path = Path(stage) / name
            path.write_bytes(git("archive", f"--format={fmt}", "--prefix=" + base + "/", commit))
            if fmt == "zip":
                with zipfile.ZipFile(path) as archive:
                    if archive.testzip():
                        raise SystemExit("Invalid ZIP archive")
            sums.append(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + name)
        (Path(stage) / "SHA256SUMS").write_text("\n".join(sums) + "\n")
        for path in Path(stage).iterdir():
            path.replace(DEST / path.name)
    print(commit, DEST, *sums, sep="\n")


if __name__ == "__main__":
    main()
