from __future__ import annotations

import csv

from phishguard_detection import FEATURE_NAMES

from phishguard_pipeline.cli import EXIT_TRAINING_NOT_CONFIGURED, main
from phishguard_pipeline.features import featurise, iter_labelled_urls


def test_train_is_not_configured(capsys):
    assert main(["train"]) == EXIT_TRAINING_NOT_CONFIGURED
    assert "Training not configured" in capsys.readouterr().err


def test_featurise_uses_production_schema(tmp_path):
    src = tmp_path / "in.csv"
    src.write_text("url,label\nhttps://www.example.com/,0\nhttp://paypa1-login.test/verify,1\nnot a url,1\n")
    out = tmp_path / "out.csv"
    result = featurise(iter_labelled_urls(src), out)
    assert result["rows"] == 2 and result["skipped_unparseable"] == 1
    rows = list(csv.reader(out.open()))
    assert rows[0] == ["label", *FEATURE_NAMES]
    assert len(rows[1]) == len(FEATURE_NAMES) + 1
