"""Operator command line: `phishguard <command>` inside the backend container."""

from __future__ import annotations

import argparse
import getpass
import json
import sys

from sqlalchemy import select


def _db():
    from .db import SessionLocal

    return SessionLocal()


def cmd_create_admin(args) -> int:
    from .audit import audit
    from .models import User
    from .routers.auth import _valid_email
    from .security import hash_password, validate_password_strength

    email = _valid_email(args.email)
    password = getpass.getpass("New admin password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
    problem = validate_password_strength(password)
    if problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2
    with _db() as db:
        if db.execute(select(User).where(User.email == email)).scalars().first():
            print("error: a user with this email already exists", file=sys.stderr)
            return 2
        u = User(email=email, display_name=args.name or "", password_hash=hash_password(password), role="admin")
        db.add(u)
        db.flush()
        audit(db, actor_type="system", actor_id=None, actor_label="cli", action="user.created",
              target_type="user", target_id=u.id, details={"role": "admin", "via": "cli"})
        from .config import get_settings
        from .services.settings_service import set_value

        set_value(db, "setup_token_hash", None)
        db.commit()
        (get_settings().data_dir / "setup_token").unlink(missing_ok=True)
    print(f"Created administrator {email}")
    return 0


def cmd_register_models(args) -> int:
    from .services.model_registry import scan_and_register

    with _db() as db:
        results = scan_and_register(db)
        db.commit()
    print(json.dumps(results, indent=2, default=str))
    return 0 if all(r.get("ok") for r in results) else 1


def cmd_export_dataset(args) -> int:
    from .services.dataset_export import create_job

    with _db() as db:
        job = create_job(db, {"include_reviewed_feedback": True, "include_threat_feeds": args.include_feeds, "note": "cli"}, None)
        db.commit()
        print(json.dumps({"job": job.id, "status": job.status, "rows": job.dataset_rows,
                          "file": job.dataset_file, "message": job.message}, indent=2))
    return 0


def cmd_purge(args) -> int:
    from .services.maintenance import purge_expired

    with _db() as db:
        print(json.dumps(purge_expired(db)))
    return 0


def cmd_sync_feeds(args) -> int:
    from .models import ThreatFeed
    from .services.threat_intel import ensure_default_feeds, sync_feed

    with _db() as db:
        ensure_default_feeds(db)
        db.commit()
        feeds = db.execute(select(ThreatFeed).where(ThreatFeed.enabled.is_(True))).scalars().all()
        if args.feed:
            feeds = [f for f in feeds if f.id == args.feed]
        if not feeds:
            print("No enabled feeds to synchronise.")
            return 0
        for f in feeds:
            print(f.id, json.dumps(sync_feed(db, f)))
    return 0


def cmd_setup_token(args) -> int:
    from .config import get_settings

    path = get_settings().data_dir / "setup_token"
    if not path.exists():
        print("No setup token exists (an administrator has already been created).")
        return 1
    print(path.read_text().strip())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="phishguard")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("create-admin", help="create an administrator (password read from TTY or stdin)")
    a.add_argument("--email", required=True)
    a.add_argument("--name", default="")
    a.set_defaults(func=cmd_create_admin)
    sub.add_parser("register-models", help="scan the models directory and register artifacts").set_defaults(func=cmd_register_models)
    e = sub.add_parser("export-dataset", help="export reviewed labels as a feature dataset")
    e.add_argument("--include-feeds", action="store_true")
    e.set_defaults(func=cmd_export_dataset)
    sub.add_parser("purge", help="apply retention settings now").set_defaults(func=cmd_purge)
    s = sub.add_parser("sync-feeds", help="synchronise enabled threat feeds now")
    s.add_argument("--feed")
    s.set_defaults(func=cmd_sync_feeds)
    sub.add_parser("setup-token", help="print the one-time initial setup token").set_defaults(func=cmd_setup_token)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
