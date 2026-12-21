"""Administrative CLI.

    python -m app.cli create-user --username alice --role admin

The password is read interactively (never from argv, so it stays out of shell
history). For automation, set CLOUDGUARD_NEW_PASSWORD in the environment.
"""

import argparse
import getpass
import os
import sys

from app import audit
from app.db import session_factory
from app.modules.users.service import UserError, create_user


def _read_password() -> str:
    env = os.environ.get("CLOUDGUARD_NEW_PASSWORD")
    if env:
        return env
    if not sys.stdin.isatty():
        sys.exit(
            "No TTY available: run with 'docker compose exec' (not -T) or set "
            "CLOUDGUARD_NEW_PASSWORD."
        )
    first = getpass.getpass("Password (min 12 characters): ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        sys.exit("Passwords do not match.")
    return first


def cmd_create_user(args: argparse.Namespace) -> int:
    password = _read_password()
    with session_factory()() as db:
        try:
            user = create_user(db, args.username, password, args.role)
        except UserError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        audit.record(
            db,
            "user.create",
            actor_label="cli",
            target_type="user",
            target_id=str(user.id),
            details={"username": user.username, "role": user.role},
        )
        db.commit()
        print(f"Created {user.role} user '{user.username}'.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cloudguard")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("create-user", help="Create a dashboard user")
    p.add_argument("--username", required=True)
    p.add_argument("--role", choices=["admin", "viewer"], default="admin")
    p.set_defaults(func=cmd_create_user)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
