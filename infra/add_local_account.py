import argparse
import json
import os
from pathlib import Path
from uuid import uuid4

from backend.passwords import USERNAME_PATTERN
from infra.setup import make_account, prompt_password, write_new


def main():
    cli=argparse.ArgumentParser(description="Add one local account to the existing account file")
    cli.add_argument("username")
    cli.add_argument("--role",choices=("admin","researcher","viewer"),default="researcher")
    args=cli.parse_args()
    if not USERNAME_PATTERN.fullmatch(args.username):
        cli.error("Invalid username")
    path=Path(".local/accounts.json")
    accounts=json.loads(path.read_text(encoding="utf-8"))
    if args.username in accounts:
        cli.error("Account already exists")
    accounts[args.username]=make_account(args.role,prompt_password(args.username))
    temporary=path.with_name(f".accounts-{uuid4().hex}.tmp")
    try:
        write_new(temporary,json.dumps(accounts).encode())
        os.replace(temporary,path)
    finally:
        temporary.unlink(missing_ok=True)
    print("Account saved. Recreate the local API container to reload the account file.")


if __name__=="__main__":
    main()
