from __future__ import annotations

import io

from sqlalchemy import func, select

from app.cli import main
from app.db import SessionLocal
from app.models import Verdict


def test_check_links_reports_each_link_and_keeps_history_empty(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(
        "\ufeff# a comment\n\nhttps://www.example.com/docs\nhttp://paypa1-secure-login.test/verify/account\nnot a link\n"))
    assert main(["check-links"]) == 0
    out = capsys.readouterr().out
    assert "ALLOW" in out and "BLOCK" in out and "              - " in out
    assert "Checked 3: 1 allowed, 1 warned, 1 blocked." in out
    with SessionLocal() as db:
        assert db.scalar(select(func.count()).select_from(Verdict)) == 0


def test_check_links_refuses_an_empty_list(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("# only a comment\n"))
    assert main(["check-links"]) == 2
    assert "no links to check" in capsys.readouterr().err
