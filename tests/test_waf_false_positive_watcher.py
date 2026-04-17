import json

from waf_false_positive_watcher import (
    Config,
    PatternEngine,
    parse_csv_env_list,
    parse_waf_event,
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
