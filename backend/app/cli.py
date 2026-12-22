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
    from .routers.auth import _valid_login
    from .security import hash_password, validate_password_strength

    email = _valid_login(args.email)
    password = getpass.getpass("New admin password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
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


def cmd_retrain(args) -> int:
    from pathlib import Path

    from .audit import audit
    from .services.retraining import run_retraining

    base = Path(args.base_dataset) if args.base_dataset else None
    with _db() as db:
        job = run_retraining(db, base_dataset=base, include_feedback=not args.no_feedback,
                             include_feeds=args.include_feeds, model_id=args.model_id, algorithm=args.algorithm,
                             test_size=args.test_size, val_size=args.val_size, seed=args.seed,
                             threshold=args.threshold, suspicious_fpr=args.suspicious_fpr, high_fpr=args.high_fpr,
                             n_estimators=args.n_estimators, max_depth=args.max_depth,
                             min_per_class=args.min_per_class)
        audit(db, actor_type="system", actor_id=None, actor_label="cli", action="retraining.run",
              target_type="retraining_job", target_id=job.id,
              details={"status": job.status, "model_id": job.params.get("model_id"), "rows": job.dataset_rows})
        db.commit()
        print(json.dumps({"job": job.id, "status": job.status, "rows": job.dataset_rows, "label_counts": job.label_counts,
                          "message": job.message, "result": job.params.get("result")}, indent=2, default=str))
    return 0 if job.status == "trained_registered" else 1


def cmd_install_bundled_models(args) -> int:
    from .services.bundled_models import install_bundled_models

    with _db() as db:
        results = install_bundled_models(db)
        db.commit()
    print(json.dumps(results, indent=2, default=str))
    return 0 if all(r.get("ok") for r in results) else 1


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

    settings = get_settings()
    path = settings.data_dir / "setup_token"
    if not path.exists():
        print("No setup token exists (an administrator has already been created).")
        return 1
    token = path.read_text().strip()
    base = settings.public_url.rstrip("/") or "https://localhost"
    print(token)
    # The token sits in the URL fragment, so it is never sent to the server or written to access logs.
    print(f"Open this link to finish setup: {base}/setup#token={token}")
    return 0


def cmd_enrollment_code(args) -> int:
    """Print a new browser enrolment code. PhishGuard Setup gives it to Chrome as policy."""
    from datetime import timedelta

    from .audit import audit
    from .models import EnrollmentCode, utcnow
    from .security import keyed_hash, new_enrollment_code, normalise_enrollment_code

    if not 1 <= args.max_uses <= 1000 or not 1 <= args.hours <= 24 * 30:
        print("error: --max-uses must be 1-1000 and --hours 1-720", file=sys.stderr)
        return 2
    code = new_enrollment_code()
    norm = normalise_enrollment_code(code)
    with _db() as db:
        if args.replace:  # one unused code per label at a time, so a re-run leaves no spare code behind
            unused = select(EnrollmentCode).where(EnrollmentCode.label == args.label, EnrollmentCode.revoked.is_(False),
                                                  EnrollmentCode.uses < EnrollmentCode.max_uses)
            for old in db.execute(unused).scalars():
                old.revoked = True
        row = EnrollmentCode(code_hash=keyed_hash(norm), code_hint=norm[:4], label=args.label,
                             expires_at=utcnow() + timedelta(hours=args.hours), max_uses=args.max_uses)
        db.add(row)
        db.flush()
        audit(db, actor_type="system", actor_id=None, actor_label="cli", action="enrollment_code.created",
              target_type="enrollment_code", target_id=row.id, details={"label": args.label, "max_uses": args.max_uses})
        db.commit()
    print(code)
    return 0


def cmd_check_links(args) -> int:
    """Check links read from standard input with the live rules and model. Nothing is opened or added to history."""
    from collections import Counter

    from .services.checker import evaluate

    counts: Counter[str] = Counter()
    with _db() as db:
        for line in sys.stdin:
            url = line.strip().lstrip("\ufeff")
            if not url or url.startswith("#"):
                continue
            d = evaluate(db, url)
            counts[d["action"]] += 1
            score = d["detection"]["risk_score"]
            print(f"{d['action'].upper():<6}{'-' if score is None else format(score, '.1f'):>6}  {url}")
            if d["action"] != "allow":
                for reason in d["reasons"]:
                    print(f"              - {reason}")
    if not counts:
        print("error: no links to check. Give one web address per line.", file=sys.stderr)
        return 2
    print(f"\nChecked {counts.total()}: {counts['allow']} allowed, {counts['warn']} warned, {counts['block']} blocked.")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="phishguard")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("create-admin", help="create an administrator (password read from TTY or stdin)")
    a.add_argument("--username", "--email", dest="email", required=True)
    a.add_argument("--name", default="")
    a.set_defaults(func=cmd_create_admin)
    sub.add_parser("register-models", help="scan the models directory and register artifacts").set_defaults(func=cmd_register_models)
    e = sub.add_parser("export-dataset", help="export reviewed labels as a feature dataset")
    e.add_argument("--include-feeds", action="store_true")
    e.set_defaults(func=cmd_export_dataset)
    r = sub.add_parser("retrain", help="train, evaluate and register a new model from reviewed feedback, feeds and a base dataset")
    r.add_argument("--base-dataset", help="CSV in the training kit's featurize.py format (or a console export)")
    r.add_argument("--include-feeds", action="store_true", help="add active indicators of enabled threat feeds as phishing rows")
    r.add_argument("--no-feedback", action="store_true", help="leave out approved console feedback")
    r.add_argument("--model-id", help="directory name and id of the new model (default: <lr|rf|et|gb|xgb>-retrained-<timestamp>)")
    r.add_argument("--algorithm", default="logistic_regression",
                   choices=["logistic_regression", "random_forest", "extra_trees", "gradient_boosting", "xgboost"],
                   help="logistic_regression is saved with skops; the tree models in data-only JSON formats")
    r.add_argument("--test-size", type=float, default=0.2, help="share of sites held out for the final test")
    r.add_argument("--val-size", type=float, default=0.2, help="share of sites used to pick thresholds")
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--threshold", type=float, default=None,
                   help="decision threshold (default: best F1 on the validation sites)")
    r.add_argument("--suspicious-fpr", type=float, default=0.05,
                   help="target validation false positive rate for the recommended suspicious threshold")
    r.add_argument("--high-fpr", type=float, default=0.01,
                   help="target validation false positive rate for the recommended high threshold")
    r.add_argument("--n-estimators", type=int, default=None, help="number of trees (tree models only)")
    r.add_argument("--max-depth", type=int, default=None, help="maximum tree depth (tree models only)")
    r.add_argument("--min-per-class", type=int, default=50)
    r.set_defaults(func=cmd_retrain)
    sub.add_parser("install-bundled-models", help="copy the models shipped in the image into the models directory and register them").set_defaults(func=cmd_install_bundled_models)
    sub.add_parser("purge", help="apply retention settings now").set_defaults(func=cmd_purge)
    s = sub.add_parser("sync-feeds", help="synchronise enabled threat feeds now")
    s.add_argument("--feed")
    s.set_defaults(func=cmd_sync_feeds)
    sub.add_parser("setup-token", help="print the one-time initial setup token").set_defaults(func=cmd_setup_token)
    sub.add_parser("check-links", help="check links from standard input, one per line, without opening them").set_defaults(func=cmd_check_links)
    c = sub.add_parser("enrollment-code", help="print a new browser enrolment code (single-use by default)")
    c.add_argument("--label", default="PhishGuard Setup")
    c.add_argument("--max-uses", type=int, default=1)
    c.add_argument("--hours", type=int, default=24, help="lifetime in hours (1-720)")
    c.add_argument("--replace", action="store_true", help="revoke earlier codes with the same label first")
    c.set_defaults(func=cmd_enrollment_code)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
