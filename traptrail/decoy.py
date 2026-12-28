"""Decoy account setup, netapi32.dll integrity check, bait-file SHA-256 check, and local user enum."""
import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

DECOY_ACCOUNT = "backup_admin"
FAKE_PASS = "Fake#Pass2026!"
BASELINE_FILE = Path("bait_baseline.json")

def _hash_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def record_bait_baseline(bait_path: Path) -> dict:
    st = bait_path.stat()
    meta = {
        "path": str(bait_path),
        "sha256": _hash_file(bait_path),
        "atime": datetime.fromtimestamp(st.st_atime, timezone.utc).isoformat(),
        "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
    }
    BASELINE_FILE.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta

def check_bait_integrity(bait_path: str | None = None) -> dict:
    if bait_path:
        p = Path(bait_path)
    elif BASELINE_FILE.exists():
        p = Path(json.loads(BASELINE_FILE.read_text(encoding="utf-8"))["path"])
    else:
        p = Path.home() / "Documents" / "server_passwords.txt"

    if not p.exists():
        return {"path": str(p), "exists": False, "status": "MISSING (bait file not found)"}

    st = p.stat()
    curr_hash = _hash_file(p)
    curr_atime = datetime.fromtimestamp(st.st_atime, timezone.utc).isoformat()
    curr_mtime = datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()

    if not BASELINE_FILE.exists():
        record_bait_baseline(p)
        return {
            "path": str(p),
            "exists": True,
            "sha256": curr_hash,
            "atime": curr_atime,
            "status": "BASELINE CREATED (future checks will detect edits or access)",
        }

    base = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
    if curr_hash != base.get("sha256"):
        status = "ALERT (bait file MODIFIED — SHA-256 mismatch)"
    elif curr_atime != base.get("atime"):
        status = f"WARNING (bait file ACCESSED — atime changed to {curr_atime})"
    else:
        status = "OK (SHA-256 and atime unchanged)"

    return {
        "path": str(p),
        "exists": True,
        "sha256": curr_hash,
        "atime": curr_atime,
        "mtime": curr_mtime,
        "status": status,
    }

def setup_decoy(account: str = DECOY_ACCOUNT, bait_dir: str | None = None) -> dict:
    cmds = [
        ["net", "user", account, FAKE_PASS, "/add"],
        ["net", "user", account, "/active:no"],
        ["auditpol", "/set", "/subcategory:Logon", "/success:enable", "/failure:enable"],
        ["auditpol", "/set", "/subcategory:Credential Validation", "/success:enable", "/failure:enable"],
        ["auditpol", "/set", "/subcategory:User Account Management", "/success:enable", "/failure:enable"],
        ["auditpol", "/set", "/subcategory:Security Group Management", "/success:enable", "/failure:enable"],
        ["auditpol", "/set", "/subcategory:Audit Policy Change", "/success:enable", "/failure:enable"],
        ["wevtutil", "sl", "Security", "/ms:268435456"],
    ]
    results = []
    for c in cmds:
        p = subprocess.run(c, capture_output=True, text=True)
        results.append({"cmd": " ".join(c), "rc": p.returncode, "err": p.stderr.strip()})
    target = Path(bait_dir) if bait_dir else (Path.home() / "Documents")
    target.mkdir(parents=True, exist_ok=True)
    bait = target / "server_passwords.txt"
    bait.write_text(f"{account} / {FAKE_PASS}\n", encoding="utf-8")
    baseline = record_bait_baseline(bait)
    return {"account": account, "bait_file": str(bait), "baseline_sha256": baseline["sha256"], "steps": results}

def check_decoy(account: str = DECOY_ACCOUNT) -> dict:
    try:
        import win32net
        info = win32net.NetUserGetInfo(None, account, 1)
        disabled = bool(info["flags"] & 0x0002)
        return {
            "account": account,
            "exists": True,
            "disabled": disabled,
            "status": "OK (exists and disabled)" if disabled else "ALERT (decoy is ENABLED)",
        }
    except Exception as ex:
        return {"account": account, "exists": False, "disabled": False, "status": f"MISSING or inaccessible ({ex})"}

def list_local_users() -> list[dict]:
    try:
        import win32net
        users, _, _ = win32net.NetUserEnum(None, 1)
        return [{"name": u["name"], "disabled": bool(u["flags"] & 0x0002)} for u in users]
    except Exception as ex:
        return [{"error": str(ex)}]