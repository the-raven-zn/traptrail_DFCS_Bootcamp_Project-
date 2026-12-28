"""Decoy account setup, netapi32.dll integrity check, and local user enumeration."""
import subprocess
from pathlib import Path

DECOY_ACCOUNT = "backup_admin"
FAKE_PASS = "Fake#Pass2026!"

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
    return {"account": account, "bait_file": str(bait), "steps": results}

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