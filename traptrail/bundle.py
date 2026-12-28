"""Evidence chain-of-custody bundler: zips HTML, JSON, alerts.jsonl, and SHA-256 manifest."""
import hashlib
import zipfile
from pathlib import Path

def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def create_evidence_bundle(html_path: str, json_path: str, alerts_path: str = "alerts.jsonl") -> str:
    hp = Path(html_path)
    jp = Path(json_path)
    ap = Path(alerts_path)
    zip_path = jp.with_suffix(".bundle.zip")

    files = [p for p in (hp, jp, ap) if p.exists()]
    manifest_lines = [f"{_sha256(p)}  {p.name}" for p in files]
    manifest = "\n".join(manifest_lines) + "\n"

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in files:
            zf.write(p, arcname=p.name)
        zf.writestr("manifest_sha256.txt", manifest)

    return str(zip_path)