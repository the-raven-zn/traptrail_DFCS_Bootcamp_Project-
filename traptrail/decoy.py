DECOY_ACCOUNT = "backup_admin"

def check_decoy(account: str = DECOY_ACCOUNT) -> dict:
    try:
        import win32net
        info = win32net.NetUserGetInfo(None, account, 1)
        disabled = bool(info["flags"] & 0x0002)  # UF_ACCOUNTDISABLE
        return {
            "account": account,
            "exists": True,
            "disabled": disabled,
            "status": "OK (exists and disabled)" if disabled else "ALERT (decoy is ENABLED)",
        }
    except Exception as ex:
        return {
            "account": account,
            "exists": False,
            "disabled": False,
            "status": f"MISSING or inaccessible ({ex})",
        }