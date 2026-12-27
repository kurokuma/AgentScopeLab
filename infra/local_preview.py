"""Provision first-run credentials for a loopback-only local preview."""

import json
import secrets
from pathlib import Path

from infra.setup import issue_certificate, make_account, write_new


def main():
    local = Path(".local")
    env = Path(".env")
    if env.exists() or local.exists():
        raise SystemExit("Existing local configuration found")
    issue_certificate(local / "tls", ["127.0.0.1"])
    passwords = {username: secrets.token_urlsafe(20) for username in ("admin", "viewer")}
    write_new(local / "accounts.json", json.dumps({
        name: make_account(name, password) for name, password in passwords.items()
    }).encode())
    write_new(local / "local-login.txt", (
        "AgentScope Lab · local preview\nhttps://127.0.0.1:3000/dashboard\n\n"
        + "\n".join(f"{name}: {password}" for name, password in passwords.items()) + "\n"
    ).encode())
    write_new(env, (
        "LAB_ORIGIN=https://127.0.0.1:3000\nTARGET_BIND=127.0.0.1\nADMIN_BIND=127.0.0.1\n"
        "TARGET_ALLOW=127.0.0.1/32\nADMIN_ALLOW=127.0.0.1/32\n"
        f"POSTGRES_PASSWORD={secrets.token_hex(32)}\nPOSTGRES_ADMIN_PASSWORD={secrets.token_hex(32)}\n"
        f"POSTGRES_INGRESS_PASSWORD={secrets.token_hex(32)}\n"
    ).encode())
    print("Created loopback configuration and .local/local-login.txt")


if __name__ == "__main__":
    main()
