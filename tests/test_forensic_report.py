import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agent_warden.forensic_report import Inputs, gather, main, parse_ts, read_jsonl


def test_parse_ts_accepts_iso_and_zulu():
    assert parse_ts("2026-01-01T00:00:00+00:00") is not None
    assert parse_ts("2026-01-01T00:00:00Z") is not None


def test_parse_ts_invalid_returns_none():
    assert parse_ts("not-a-timestamp") is None
    assert parse_ts(None) is None


def test_gather_accepts_current_halt_reports_and_preserves_incidents(tmp_path):
    logs = tmp_path / "sysmond"
    incidents = logs / "incidents"
    incidents.mkdir(parents=True)

    now = datetime.now(timezone.utc)
    (incidents / "incident.json").write_text(
        json.dumps({"incident_report": {"generated_at": now.isoformat()}}),
        encoding="utf-8",
    )
    (incidents / "halt.json").write_text(
        json.dumps({"halt_report": {"generated_at": now.isoformat()}}),
        encoding="utf-8",
    )
    (incidents / "stale-halt.json").write_text(
        json.dumps(
            {"halt_report": {"generated_at": (now - timedelta(hours=2)).isoformat()}}
        ),
        encoding="utf-8",
    )

    report = gather(
        Inputs(workspace=tmp_path / "workspace", sysmond_logs=logs, last_hours=1)
    )

    assert report["counts"]["warden_incidents"] == 2
    current_halts = {
        item["halt_report"]["generated_at"]
        for item in report["incidents"]
        if "halt_report" in item
    }
    assert current_halts == {now.isoformat()}


def test_gather_separates_active_controls_from_audit_only_outcomes(tmp_path):
    logs = tmp_path / "sysmond"
    logs.mkdir()
    now = datetime.now(timezone.utc).isoformat()
    rows = [
        {"timestamp": now, "verdict": "KILL", "reason": "legacy active kill"},
        {
            "timestamp": now,
            "verdict": "KILL",
            "reason": "active kill",
            "control_mode": "active",
        },
        {
            "timestamp": now,
            "verdict": "KILL",
            "reason": "audit-only would kill",
            "control_mode": "audit_only",
        },
        {
            "timestamp": now,
            "verdict": "HALT",
            "reason": "active halt",
            "control_mode": "active",
        },
        {
            "timestamp": now,
            "verdict": "HALT",
            "reason": "audit-only would halt",
            "control_mode": "audit_only",
        },
    ]
    (logs / "actions_test.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )

    report = gather(
        Inputs(workspace=tmp_path / "workspace", sysmond_logs=logs, last_hours=1)
    )

    assert report["counts"]["warden_kill_events"] == 2
    assert report["counts"]["warden_would_kill_events"] == 1
    assert report["highlights"]["recent_kill_reasons"] == [
        "legacy active kill",
        "active kill",
    ]
    assert report["highlights"]["recent_would_kill_reasons"] == [
        "audit-only would kill"
    ]
    assert report["counts"]["warden_halt_events"] == 1
    assert report["counts"]["warden_would_halt_events"] == 1
    assert report["highlights"]["recent_halt_reasons"] == ["active halt"]
    assert report["highlights"]["recent_would_halt_reasons"] == [
        "audit-only would halt"
    ]


def test_cli_prints_json_without_creating_an_openclaw_report(monkeypatch, tmp_path, capsys):
    logs = tmp_path / "evidence"
    workspace = tmp_path / "workspace"
    logs.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        [
            "agent-gorgon-forensic",
            "--workspace",
            str(workspace),
            "--sysmond-logs",
            str(logs),
        ],
    )

    assert main() == 0
    report = json.loads(capsys.readouterr().out)
    assert report["window_hours"] == 24
    assert report["counts"]["warden_actions"] == 0
    assert not (workspace / "security").exists()


@pytest.mark.parametrize(
    "options", [("--latest", "--last-hours", "24"), ("--last-hours=24", "--latest")]
)
def test_latest_rejects_explicit_default_window(monkeypatch, capsys, tmp_path, options):
    monkeypatch.setattr(
        "sys.argv", ["agent-gorgon-forensic", "--evidence-dir", str(tmp_path), *options]
    )
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    result = capsys.readouterr()
    assert result.out == ""
    assert "--latest" in result.err and "--last-hours" in result.err


def _run_latest(monkeypatch, capsys, logs, *args):
    monkeypatch.setattr(
        "sys.argv", ["agent-gorgon-forensic", "--latest", "--evidence-dir", str(logs), *args]
    )
    status = main()
    return status, capsys.readouterr()


def test_latest_uses_utc_session_and_leaves_evidence_unchanged(monkeypatch, tmp_path, capsys):
    old = tmp_path / "actions_20231231_235959.jsonl"
    latest = tmp_path / "actions_20240101_000000.jsonl"
    rows = [
        {"verdict": "SAFE", "reason": "allowed"},
        {"verdict": "FLAG", "reason": "review"},
        {"verdict": "HALT", "reason": "audit halt", "control_mode": "audit_only"},
        {"verdict": "KILL", "reason": "audit kill", "control_mode": "audit_only"},
        {"verdict": "HALT", "reason": "active halt", "control_mode": "active"},
        {"verdict": "KILL", "reason": "legacy active kill"},
    ]
    latest.write_text(
        "".join(json.dumps({"timestamp": "2024-01-01T00:00:01Z", **row}) + "\n" for row in rows),
        encoding="utf-8",
    )
    os.utime(latest, (1, 1))
    old.write_text('{"verdict":"KILL","reason":"older run"}\n', encoding="utf-8")
    (tmp_path / "actions_20240230_000000.jsonl").write_bytes(b"invalid date")
    (tmp_path / "actions_20240101_0000001.jsonl").write_bytes(b"seven digits")
    (tmp_path / "actions_20240101_000000copy.jsonl").write_bytes(b"no delimiter")
    (tmp_path / "actions_test.jsonl").write_bytes(b"unrelated")

    def snapshot():
        return {
            path.name: (path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns)
            for path in tmp_path.iterdir()
        }

    before = snapshot()
    status, result = _run_latest(monkeypatch, capsys, tmp_path)
    assert status == 0
    assert result.err == ""
    assert json.loads(result.out) == {
        "session_id": "20240101_000000",
        "action_log": str(latest),
        "counts": {
            "warden_actions": 6,
            "warden_safe_events": 1,
            "warden_flag_events": 1,
            "warden_kill_events": 1,
            "warden_would_kill_events": 1,
            "warden_halt_events": 1,
            "warden_would_halt_events": 1,
        },
        "highlights": {
            "recent_flag_reasons": ["review"],
            "recent_kill_reasons": ["legacy active kill"],
            "recent_would_kill_reasons": ["audit kill"],
            "recent_halt_reasons": ["active halt"],
            "recent_would_halt_reasons": ["audit halt"],
        },
    }
    assert snapshot() == before


def test_latest_keeps_last_ten_reasons_per_category_in_log_order(monkeypatch, tmp_path, capsys):
    categories = {
        "flag": ("FLAG", "active"),
        "kill": ("KILL", "active"),
        "would_kill": ("KILL", "audit_only"),
        "halt": ("HALT", "active"),
        "would_halt": ("HALT", "audit_only"),
    }
    now = datetime.now(timezone.utc).isoformat()
    log = tmp_path / "actions_20240101_000000.jsonl"
    with log.open("w", encoding="utf-8") as stream:
        for i in range(13):
            for category, (verdict, mode) in categories.items():
                row = {
                    "timestamp": now,
                    "verdict": verdict,
                    "control_mode": mode,
                    "reason": f"{category} {i}",
                }
                stream.write(json.dumps(row) + "\n")

    status, result = _run_latest(monkeypatch, capsys, tmp_path)
    assert status == 0
    latest = json.loads(result.out)
    historical = gather(Inputs(workspace=tmp_path, sysmond_logs=tmp_path, last_hours=1))
    for category in categories:
        key = f"recent_{category}_reasons"
        assert latest["counts"][f"warden_{category}_events"] == 13
        assert latest["highlights"][key] == [f"{category} {i}" for i in range(3, 13)]
        if category != "flag":
            assert historical["highlights"][key] == [f"{category} {i}" for i in range(10)]


@pytest.mark.parametrize("directory_exists", [False, True])
def test_latest_reports_no_run(monkeypatch, tmp_path, capsys, directory_exists):
    logs = tmp_path / "logs"
    if directory_exists:
        logs.mkdir()
        (logs / "actions_unrelated.jsonl").touch()
    status, result = _run_latest(monkeypatch, capsys, logs)
    assert status != 0
    assert result.out == ""
    assert "No action log found" in result.err
    assert str(logs) in result.err
    assert logs.exists() == directory_exists


@pytest.mark.parametrize("suffix", ["_copy", "-copy", ".copy"])
def test_latest_rejects_ambiguous_session(monkeypatch, tmp_path, capsys, suffix):
    (tmp_path / "actions_20240101_000000.jsonl").write_bytes(b'{"verdict":"SAFE"}\n')
    (tmp_path / f"actions_20240101_000000{suffix}.jsonl").write_bytes(b'{"verdict":"KILL"}\n')
    status, result = _run_latest(monkeypatch, capsys, tmp_path)
    assert status != 0
    assert result.out == ""
    assert "Ambiguous action logs" in result.err
    assert "20240101_000000" in result.err


def test_latest_ignores_suffixed_directories_but_rejects_selected_directory(
    monkeypatch, tmp_path, capsys
):
    (tmp_path / "actions_20240101_000000.jsonl").write_bytes(b'{"verdict":"SAFE"}\n')
    (tmp_path / "actions_20240101_000000_copy.jsonl").mkdir()
    status, result = _run_latest(monkeypatch, capsys, tmp_path)
    assert status == 0
    assert json.loads(result.out)["counts"]["warden_safe_events"] == 1

    newest = tmp_path / "actions_20240102_000000.jsonl"
    newest.mkdir()
    status, result = _run_latest(monkeypatch, capsys, tmp_path)
    assert status != 0
    assert result.out == ""
    assert str(newest) in result.err


def test_latest_reports_unreadable_log_without_falling_back(monkeypatch, tmp_path, capsys):
    (tmp_path / "actions_20240101_000000.jsonl").write_bytes(b'{"verdict":"SAFE"}\n')
    latest = tmp_path / "actions_20240102_000000.jsonl"
    latest.touch()
    original_open = os.open

    def deny_latest(path, *args, **kwargs):
        if Path(path) == latest:
            raise PermissionError(f"Permission denied for {path}")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny_latest)
    status, result = _run_latest(monkeypatch, capsys, tmp_path)
    assert status != 0
    assert result.out == ""
    assert "Cannot read" in result.err
    assert str(latest) in result.err


@pytest.mark.parametrize("operation", ["fstat", "fdopen"])
def test_latest_closes_descriptor_on_open_failure(monkeypatch, tmp_path, operation):
    latest = tmp_path / "actions_20240102_000000.jsonl"
    latest.touch()
    opened = []

    def fail(fd, *args, **kwargs):
        opened.append(fd)
        raise OSError("open failed")

    with monkeypatch.context() as patch:
        patch.setattr(os, operation, fail)
        with pytest.raises(OSError, match="open failed"):
            read_jsonl(latest, strict=True)
    with pytest.raises(OSError):
        os.fstat(opened[0])


def test_latest_rejects_duplicate_control_mode_only_in_strict_reader(monkeypatch, tmp_path, capsys):
    latest = tmp_path / "actions_20240102_000000.jsonl"
    latest.write_bytes(b'{"verdict":"KILL","control_mode":"audit_only","control_mode":"active"}\n')
    status, result = _run_latest(monkeypatch, capsys, tmp_path)
    assert status != 0
    assert result.out == ""
    assert "duplicate JSON object key" in result.err
    assert f"{latest}:1" in result.err
    assert read_jsonl(latest)[0]["control_mode"] == "active"


@pytest.mark.parametrize(
    ("content", "diagnostic"),
    [
        (b"", "Empty action log"),
        (b'{"verdict":"SAFE"}\n{broken\n', "Malformed JSON"),
        (b"[]\n", "Malformed action record"),
        (b'{"verdict":"KILL","control_mode":"unknown"}\n', "Malformed action record"),
        (b'{"verdict":"FLAG","reason":NaN}\n', "Malformed action record"),
        (b"\xff\n", "Malformed UTF-8"),
    ],
)
def test_latest_reports_malformed_log_without_partial_results(
    monkeypatch, tmp_path, capsys, content, diagnostic
):
    latest = tmp_path / "actions_20240102_000000.jsonl"
    latest.write_bytes(content)
    status, result = _run_latest(monkeypatch, capsys, tmp_path)
    assert status != 0
    assert result.out == ""
    assert diagnostic in result.err
    assert str(latest) in result.err
    assert latest.read_bytes() == content


def test_latest_refuses_output_to_evidence(monkeypatch, tmp_path, capsys):
    latest = tmp_path / "actions_20240102_000000.jsonl"
    content = b'{"verdict":"SAFE"}\n'
    latest.write_bytes(content)
    with pytest.raises(SystemExit) as exc:
        _run_latest(monkeypatch, capsys, tmp_path, "--out", str(latest))
    assert exc.value.code == 2
    assert "--out" in capsys.readouterr().err
    assert latest.read_bytes() == content


def test_cli_writes_private_report_when_out_is_explicit(monkeypatch, tmp_path, capsys):
    logs = tmp_path / "evidence"
    logs.mkdir()
    out = tmp_path / "private" / "report.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "agent-gorgon-forensic",
            "--workspace",
            str(tmp_path / "workspace"),
            "--sysmond-logs",
            str(logs),
            "--out",
            str(out),
        ],
    )

    assert main() == 0
    assert capsys.readouterr().out.strip() == str(out)
    assert out.exists()
    assert out.stat().st_mode & 0o777 == 0o600
    assert out.parent.stat().st_mode & 0o777 == 0o700


def test_cli_does_not_chmod_existing_output_directory(monkeypatch, tmp_path, capsys):
    logs = tmp_path / "evidence"
    logs.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    out = shared / "report.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "agent-gorgon-forensic",
            "--workspace",
            str(tmp_path / "workspace"),
            "--evidence-dir",
            str(logs),
            "--out",
            str(out),
        ],
    )

    assert main() == 0
    assert capsys.readouterr().out.strip() == str(out)
    assert out.stat().st_mode & 0o777 == 0o600
    assert shared.stat().st_mode & 0o777 == 0o755


def test_cli_rejects_output_in_world_writable_directory(monkeypatch, tmp_path):
    logs = tmp_path / "evidence"
    logs.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o777)
    shared.chmod(0o777)
    monkeypatch.setattr(
        "sys.argv",
        [
            "agent-gorgon-forensic",
            "--workspace",
            str(tmp_path / "workspace"),
            "--evidence-dir",
            str(logs),
            "--out",
            str(shared / "report.json"),
        ],
    )

    with pytest.raises(PermissionError, match="group/world-writable"):
        main()
