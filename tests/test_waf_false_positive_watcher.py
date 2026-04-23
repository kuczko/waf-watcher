import json
import sqlite3
import tempfile
from argparse import Namespace

import waf_false_positive_watcher as watcher
from waf_false_positive_watcher import (
    CacheDB,
    Config,
    PatternEngine,
    display_rule,
    emit_false_positive_alert,
    parse_csv_env_list,
    parse_waf_event,
    run_pattern_cli,
)


def build_event(action="BLOCK", uri="/a", method="GET"):
    return {
        "timestamp": 1776090000000,
        "action": action,
        "terminatingRuleId": "Default_Action",
        "terminatingRuleType": "REGULAR",
        "webaclId": "arn:test",
        "ruleGroupList": [
            {
                "ruleGroupId": "AWS#AWSManagedRulesCommonRuleSet",
                "terminatingRule": None,
                "nonTerminatingMatchingRules": [],
            }
        ],
        "nonTerminatingMatchingRules": [],
        "httpRequest": {
            "uri": uri,
            "httpMethod": method,
            "args": "",
            "headers": [],
            "host": "example.com",
            "requestId": "req-1",
        },
    }


def test_parse_csv_env_list():
    assert parse_csv_env_list(None) == []
    assert parse_csv_env_list("") == []
    assert parse_csv_env_list("/a, /b ,,/c") == ["/a", "/b", "/c"]


def test_config_reads_ignored_uris(monkeypatch):
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setenv("CLOUDWATCH_LOG_GROUP", "/aws/waf/test")
    monkeypatch.setenv("OPENAI_API_KEY", "key")
    monkeypatch.setenv("IGNORED_URIS", "/x,/y")
    cfg = Config.from_env()
    assert cfg.ignored_uris == ["/x", "/y"]


def test_parse_waf_event_block_mode():
    event = build_event(action="BLOCK")
    parsed = parse_waf_event(json.dumps(event), "BLOCK")
    assert parsed is not None

    event["action"] = "ALLOW"
    parsed = parse_waf_event(json.dumps(event), "BLOCK")
    assert parsed is None


def test_parse_waf_event_count_mode():
    event = build_event(action="ALLOW")
    event["ruleGroupList"][0]["nonTerminatingMatchingRules"] = [
        {"ruleId": "SizeRestrictions_BODY", "action": "COUNT", "overriddenAction": "BLOCK"}
    ]
    parsed = parse_waf_event(json.dumps(event), "COUNT")
    assert parsed is not None

    event["ruleGroupList"][0]["nonTerminatingMatchingRules"] = []
    parsed = parse_waf_event(json.dumps(event), "COUNT")
    assert parsed is None


def test_parse_waf_event_invalid_json():
    assert parse_waf_event("{bad-json", "BLOCK") is None


def test_validate_pattern_safety_requires_anchor_and_shape():
    conditions = [
        {"field": "http_method", "operator": "eq", "value": "POST"},
        {"field": "uri", "operator": "starts_with", "value": "/api"},
    ]
    ok, reason = PatternEngine.validate_pattern_safety(conditions)
    assert not ok
    assert "missing rule anchor" in reason

    conditions.append(
        {"field": "count_rule_ids", "operator": "contains", "value": "SizeRestrictions_BODY"}
    )
    ok, _ = PatternEngine.validate_pattern_safety(conditions)
    assert ok


def test_ensure_rule_anchor_prefers_effective_block_rule():
    conditions = [{"field": "uri", "operator": "starts_with", "value": "/x"}]
    features = {
        "effective_block_rule_id": "CrossSiteScripting_BODY",
        "count_rule_ids": "SizeRestrictions_BODY",
        "terminating_rule_id": "Default_Action",
    }
    anchored, injected = PatternEngine.ensure_rule_anchor(conditions, features)
    assert injected == "effective_block_rule_id"
    assert any(
        c["field"] == "effective_block_rule_id" and c["value"] == "CrossSiteScripting_BODY"
        for c in anchored
    )


def test_match_conditions_are_anded():
    features = {"uri": "/api/v1", "http_method": "POST", "count_rule_ids": "SizeRestrictions_BODY"}
    conditions_ok = [
        {"field": "uri", "operator": "starts_with", "value": "/api"},
        {"field": "http_method", "operator": "eq", "value": "POST"},
    ]
    conditions_bad = [
        {"field": "uri", "operator": "starts_with", "value": "/api"},
        {"field": "http_method", "operator": "eq", "value": "GET"},
    ]
    assert PatternEngine.match_conditions(features, conditions_ok)
    assert not PatternEngine.match_conditions(features, conditions_bad)


def test_extract_event_features_effective_block_rule():
    event = build_event(action="BLOCK", uri="/chat", method="POST")
    event["ruleGroupList"][0]["terminatingRule"] = {
        "ruleId": "EC2MetaDataSSRF_BODY",
        "action": "BLOCK",
        "overriddenAction": "BLOCK",
    }
    event["ruleGroupList"][0]["nonTerminatingMatchingRules"] = [
        {"ruleId": "SizeRestrictions_BODY", "action": "COUNT", "overriddenAction": "BLOCK"}
    ]
    features = PatternEngine.extract_event_features(event)
    assert features["effective_block_rule_id"] == "EC2MetaDataSSRF_BODY"
    assert "SizeRestrictions_BODY" in features["count_rule_ids"]


def test_display_rule_priority():
    features = {
        "effective_block_rule_id": "CrossSiteScripting_BODY",
        "count_rule_ids": "SizeRestrictions_BODY",
        "terminating_rule_id": "Default_Action",
    }
    assert display_rule(features) == "CrossSiteScripting_BODY"


def test_cachedb_ignore_pattern_flow():
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        db = CacheDB(tmp.name)
        pattern_id = db.create_pattern_rule(
            classification="false_positive",
            reason="test",
            conditions=[
                {"field": "count_rule_ids", "operator": "contains", "value": "SizeRestrictions_BODY"},
                {"field": "uri", "operator": "starts_with", "value": "/session_info"},
            ],
        )
        assert pattern_id > 0
        assert db.set_pattern_ignored(pattern_id, True)
        ignored = db.list_ignored_patterns()
        assert any(int(row["id"]) == pattern_id for row in ignored)
        assert db.set_pattern_ignored(pattern_id, False)
        ignored = db.list_ignored_patterns()
        assert not any(int(row["id"]) == pattern_id for row in ignored)


def test_cachedb_migrates_ignored_column():
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        conn = sqlite3.connect(tmp.name)
        conn.execute(
            """
            CREATE TABLE pattern_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                classification TEXT NOT NULL,
                reason TEXT NOT NULL,
                conditions_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_hash TEXT NOT NULL UNIQUE,
                classification TEXT NOT NULL,
                confidence REAL,
                reason TEXT,
                source TEXT NOT NULL,
                matched_rule_id INTEGER,
                raw_event_json TEXT NOT NULL,
                ai_response_json TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
        conn.close()

        db = CacheDB(tmp.name)
        cols = [row["name"] for row in db.conn.execute("PRAGMA table_info(pattern_rules)").fetchall()]
        assert "ignored" in cols


def test_cli_show_pattern(monkeypatch, capsys):
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        monkeypatch.setenv("SQLITE_PATH", tmp.name)
        db = CacheDB(tmp.name)
        pattern_id = db.create_pattern_rule(
            classification="false_positive",
            reason="test-show",
            conditions=[
                {"field": "count_rule_ids", "operator": "contains", "value": "SizeRestrictions_BODY"},
                {"field": "uri", "operator": "starts_with", "value": "/session_info"},
            ],
        )
        rc = run_pattern_cli(Namespace(patterns_command="show", id=pattern_id))
        assert rc == 0
        out = capsys.readouterr().out.strip()
        payload = json.loads(out)
        assert payload["id"] == pattern_id
        assert payload["classification"] == "false_positive"
        assert payload["ignored"] is False


def test_cli_ignore_and_unignore(monkeypatch, capsys):
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        monkeypatch.setenv("SQLITE_PATH", tmp.name)
        db = CacheDB(tmp.name)
        pattern_id = db.create_pattern_rule(
            classification="true_positive",
            reason="test-ignore",
            conditions=[
                {"field": "effective_block_rule_id", "operator": "eq", "value": "EC2MetaDataSSRF_BODY"},
                {"field": "uri", "operator": "starts_with", "value": "/api"},
            ],
        )

        rc = run_pattern_cli(Namespace(patterns_command="ignore", id=pattern_id))
        assert rc == 0
        _ = capsys.readouterr()
        row = db.get_pattern(pattern_id)
        assert int(row["ignored"]) == 1

        rc = run_pattern_cli(Namespace(patterns_command="unignore", id=pattern_id))
        assert rc == 0
        _ = capsys.readouterr()
        row = db.get_pattern(pattern_id)
        assert int(row["ignored"]) == 0


def test_cli_pattern_not_found(monkeypatch, capsys):
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        monkeypatch.setenv("SQLITE_PATH", tmp.name)
        CacheDB(tmp.name)
        rc = run_pattern_cli(Namespace(patterns_command="show", id=9999))
        assert rc == 1
        out = capsys.readouterr().out.strip()
        assert "not found" in out.lower()


def test_cli_list_ignored_and_active(monkeypatch, capsys):
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        monkeypatch.setenv("SQLITE_PATH", tmp.name)
        db = CacheDB(tmp.name)
        ignored_id = db.create_pattern_rule(
            classification="false_positive",
            reason="ignored",
            conditions=[
                {"field": "count_rule_ids", "operator": "contains", "value": "NoUserAgent_HEADER"},
                {"field": "uri", "operator": "starts_with", "value": "/remote-api"},
            ],
        )
        active_id = db.create_pattern_rule(
            classification="true_positive",
            reason="active",
            conditions=[
                {"field": "effective_block_rule_id", "operator": "eq", "value": "EC2MetaDataSSRF_BODY"},
                {"field": "uri", "operator": "starts_with", "value": "/api"},
            ],
        )
        db.set_pattern_ignored(ignored_id, True)

        rc = run_pattern_cli(Namespace(patterns_command="list-ignored"))
        assert rc == 0
        out = [line for line in capsys.readouterr().out.strip().splitlines() if line.strip()]
        assert len(out) == 1
        payload = json.loads(out[0])
        assert payload["id"] == ignored_id
        assert payload["ignored"] is True

        rc = run_pattern_cli(Namespace(patterns_command="list-active"))
        assert rc == 0
        out = [line for line in capsys.readouterr().out.strip().splitlines() if line.strip()]
        assert len(out) == 1
        payload = json.loads(out[0])
        assert payload["id"] == active_id
        assert payload["ignored"] is False


def test_emit_false_positive_alert_uses_computed_rule_for_slack(monkeypatch):
    captured = {}

    def fake_send_slack_alert(webhook_url, region, log_group, log_stream, classification_source, reason, event, rule):
        captured["webhook_url"] = webhook_url
        captured["rule"] = rule
        captured["classification_source"] = classification_source

    monkeypatch.setattr(watcher, "send_slack_alert", fake_send_slack_alert)
    event = build_event(action="BLOCK", uri="/x", method="POST")
    features = {
        "effective_block_rule_id": "EC2MetaDataSSRF_BODY",
        "count_rule_ids": "SizeRestrictions_BODY",
        "terminating_rule_id": "Default_Action",
    }
    ok = emit_false_positive_alert(
        webhook_url="https://hooks.slack.com/services/test",
        region="eu-west-1",
        log_group="lg",
        log_stream="ls",
        classification_source="pattern-cache",
        reason="r",
        event=event,
        features=features,
    )
    assert ok is True
    assert captured["rule"] == "EC2MetaDataSSRF_BODY"
