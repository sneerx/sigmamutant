"""Regression tests for the general bug-fix pass."""

from __future__ import annotations

import json
from pathlib import Path
from xml.etree import ElementTree

import pytest
import yaml
from typer.testing import CliRunner

from sigmamutant.cli import _display_error, app
from sigmamutant.errors import FixturePromotionError, SuiteError
from sigmamutant.evaluator import SigmaEvaluator
from sigmamutant.fixture_workflow import apply_fixture, export_fixture
from sigmamutant.gap_analysis import analyze_detection_gaps
from sigmamutant.models import Fixture
from sigmamutant.suite import _parse_config, _parse_fixtures
from sigmamutant.yamlio import dump_yaml
from tests.test_fixture_workflow import _evidence

runner = CliRunner()


@pytest.mark.parametrize("value", ["yes", "No", "Off", "ON", "1:30", "12:30:00"])
def test_dump_yaml_keeps_yaml_1_1_lookalike_strings_as_strings(value: str) -> None:
    document = {"detection": {"selection": {"Field": value}}}

    assert yaml.safe_load(dump_yaml(document)) == document


def test_evaluator_matches_quoted_yaml_1_1_boolean_lookalike() -> None:
    rule = {
        "title": "Quoted yes",
        "logsource": {"product": "test"},
        "detection": {"selection": {"Enabled": "yes"}, "condition": "selection"},
    }

    assert SigmaEvaluator().matches(rule, {"Enabled": "yes"}) is True


def _fixture_line(identifier: str, expected: bool, value: str) -> str:
    return json.dumps(
        {"id": identifier, "expected": expected, "event": {"Value": value}},
        ensure_ascii=False,
    )


def test_fixtures_tolerate_utf8_bom_and_crlf() -> None:
    content = (
        _fixture_line("pos", True, "a") + "\r\n" + _fixture_line("neg", False, "b")
    )

    fixtures = _parse_fixtures(b"\xef\xbb\xbf" + content.encode(), Path("f.jsonl"))

    assert [item.id for item in fixtures] == ["pos", "neg"]


def test_fixtures_keep_raw_unicode_line_separators_inside_strings() -> None:
    separator = chr(0x2028)
    content = (
        _fixture_line("pos", True, f"a{separator}b")
        + "\n"
        + _fixture_line("neg", False, "c")
    )

    fixtures = _parse_fixtures(content.encode(), Path("f.jsonl"))

    assert fixtures[0].event["Value"] == f"a{separator}b"


@pytest.mark.parametrize("version", [True, 1.0, "1"])
def test_suite_version_must_be_the_integer_one(version: object) -> None:
    document = {"version": version, "rule": "r.yml", "fixtures": "f.jsonl"}

    with pytest.raises(SuiteError, match="version must be 1"):
        _parse_config(document)


def test_mutation_junit_is_valid_xml_with_control_character_title(
    weak_suite: Path,
    tmp_path: Path,
) -> None:
    rule = weak_suite.parent / "rule.yml"
    rule.write_text(
        rule.read_text(encoding="utf-8").replace(
            "title: PowerShell encoded command", 'title: "Encoded \\x01 PS"'
        ),
        encoding="utf-8",
    )
    output = tmp_path / "out"

    result = runner.invoke(app, ["run", str(weak_suite), "--out", str(output)])

    assert result.exit_code in {0, 1}, result.output
    ElementTree.parse(output / "junit.xml")


def test_gap_analysis_reports_non_string_duplicate_ids_without_crashing() -> None:
    rule = {
        "title": "t",
        "logsource": {"product": "test"},
        "detection": {"selection": {"Value": "x"}, "condition": "selection"},
    }
    fixtures = [
        Fixture(1, True, {"Value": "x"}),  # type: ignore[arg-type]
        Fixture(1, False, {"Value": "y"}),  # type: ignore[arg-type]
    ]

    result = analyze_detection_gaps(rule, fixtures)

    assert any("unique" in error for error in result.errors)


def test_display_error_only_replaces_whole_path_segments(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.chdir(project)
    sibling = tmp_path / "proj-backup" / "suite.yml"

    message = _display_error(OSError(f"Cannot read {sibling}"))

    assert "proj-backup" in message
    assert not message.startswith("Cannot read .-backup")


def test_export_fixture_force_refuses_to_replace_a_fixture_corpus(
    weak_suite: Path,
    tmp_path: Path,
) -> None:
    evidence = _evidence(weak_suite, tmp_path)
    corpus = weak_suite.parent / "fixtures.jsonl"
    before = corpus.read_bytes()

    with pytest.raises(FixturePromotionError, match="Refusing to replace"):
        export_fixture(evidence, "candidate-1", corpus, overwrite=True)

    assert corpus.read_bytes() == before


def test_export_fixture_force_still_replaces_an_earlier_proposal(
    weak_suite: Path,
    tmp_path: Path,
) -> None:
    evidence = _evidence(weak_suite, tmp_path)
    proposal = tmp_path / "proposal.jsonl"
    export_fixture(evidence, "candidate-1", proposal)

    export_fixture(evidence, "candidate-1", proposal, overwrite=True)

    assert json.loads(proposal.read_text(encoding="utf-8"))["id"]


def test_apply_fixture_keeps_crlf_line_endings(
    weak_suite: Path,
    tmp_path: Path,
) -> None:
    corpus = weak_suite.parent / "fixtures.jsonl"
    corpus.write_bytes(
        corpus.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    )
    evidence = _evidence(weak_suite, tmp_path)

    apply_fixture(weak_suite, evidence, "candidate-1")

    content = corpus.read_bytes()
    assert content.endswith(b"\r\n")
    assert content.count(b"\n") == content.count(b"\r\n")
