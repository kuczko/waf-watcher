#!/usr/bin/env python3
import argparse
import hashlib
import json
import logging
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote_plus

import boto3
import requests
from dotenv import load_dotenv
from openai import OpenAI
from openai import APIError, APIStatusError, RateLimitError


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("waf-fp-watcher")


def env_required(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise ValueError(f"Missing required environment variable: {name}")
    return value


def parse_csv_env_list(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def mask_ip(ip: Optional[str]) -> str:
    if not ip:
        return ""
    if "." in ip:
        parts = ip.split(".")
        if len(parts) == 4:
            parts[-1] = "0"
            return ".".join(parts)
    if ":" in ip:
        parts = ip.split(":")
        if len(parts) > 2:
            return ":".join(parts[:-2] + ["xxxx", "xxxx"])
    return ip


def canonicalize_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: canonicalize_value(value[k]) for k in sorted(value.keys())}
    if isinstance(value, list):
        return [canonicalize_value(v) for v in value]
    return value


def stable_json_hash(obj: Any) -> str:
    normalized = canonicalize_value(obj)
    payload = json.dumps(normalized, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class Config:
    aws_region: str
    log_group_name: str
    sqlite_path: str
    openai_api_key: str
    openai_model: str
    slack_webhook_url: Optional[str]
    poll_interval_seconds: int
    startup_lookback_minutes: int
    startup_from_now_only: bool
    save_ai_payloads: bool
    analyzed_action: str
    log_level: str
    ignored_uris: List[str]

    @staticmethod
    def from_env() -> "Config":
        return Config(
            aws_region=env_required("AWS_REGION"),
            log_group_name=env_required("CLOUDWATCH_LOG_GROUP"),
            sqlite_path=os.getenv("SQLITE_PATH", "./waf_fp_cache.db"),
            openai_api_key=env_required("OPENAI_API_KEY"),
            openai_model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            slack_webhook_url=os.getenv("SLACK_WEBHOOK_URL"),
            poll_interval_seconds=int(os.getenv("POLL_INTERVAL_SECONDS", "8")),
            startup_lookback_minutes=int(os.getenv("STARTUP_LOOKBACK_MINUTES", "10")),
            startup_from_now_only=os.getenv("STARTUP_FROM_NOW_ONLY", "true").lower() == "true",
            save_ai_payloads=os.getenv("SAVE_AI_PAYLOADS", "false").lower() == "true",
            analyzed_action=os.getenv("ANALYZED_ACTION", "BLOCK").upper(),
            log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
            ignored_uris=parse_csv_env_list(os.getenv("IGNORED_URIS")),
        )


class CacheDB:
    def __init__(self, db_path: str):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._migrate()

    def _migrate(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS decisions (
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
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pattern_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                classification TEXT NOT NULL,
                reason TEXT NOT NULL,
                conditions_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                ignored INTEGER NOT NULL DEFAULT 0,
                hit_count INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        if not self._column_exists("pattern_rules", "ignored"):
            self.conn.execute("ALTER TABLE pattern_rules ADD COLUMN ignored INTEGER NOT NULL DEFAULT 0")
        self.conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_pattern_classification
            ON pattern_rules(classification)
            """
        )
        self.conn.commit()

    def _column_exists(self, table_name: str, column_name: str) -> bool:
        rows = self.conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        for row in rows:
            if row["name"] == column_name:
                return True
        return False

    def get_decision_for_event_hash(self, event_hash: str) -> Optional[sqlite3.Row]:
        cur = self.conn.execute(
            "SELECT * FROM decisions WHERE event_hash = ?",
            (event_hash,),
        )
        return cur.fetchone()

    def save_decision(
        self,
        event_hash: str,
        classification: str,
        confidence: Optional[float],
        reason: str,
        source: str,
        matched_rule_id: Optional[int],
        raw_event_json: str,
        ai_response_json: Optional[str],
    ) -> None:
        self.conn.execute(
            """
            INSERT OR IGNORE INTO decisions(
                event_hash, classification, confidence, reason, source,
                matched_rule_id, raw_event_json, ai_response_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_hash,
                classification,
                confidence,
                reason,
                source,
                matched_rule_id,
                raw_event_json,
                ai_response_json,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        self.conn.commit()

    def create_pattern_rule(
        self,
        classification: str,
        reason: str,
        conditions: List[Dict[str, str]],
    ) -> int:
        conditions_json = json.dumps(conditions, ensure_ascii=True, sort_keys=True)
        existing = self.conn.execute(
            """
            SELECT id FROM pattern_rules
            WHERE classification = ? AND conditions_json = ?
            LIMIT 1
            """,
            (classification, conditions_json),
        ).fetchone()
        if existing:
            return int(existing["id"])

        cur = self.conn.execute(
            """
            INSERT INTO pattern_rules(classification, reason, conditions_json, created_at, ignored, hit_count)
            VALUES (?, ?, ?, ?, 0, 0)
            """,
            (
                classification,
                reason,
                conditions_json,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def list_patterns(self, classification: str, include_ignored: bool = False) -> List[sqlite3.Row]:
        query = "SELECT * FROM pattern_rules WHERE classification = ?"
        params: Tuple[Any, ...] = (classification,)
        if not include_ignored:
            query += " AND ignored = 0"
        query += " ORDER BY id ASC"
        cur = self.conn.execute(query, params)
        return cur.fetchall()

    def list_ignored_patterns(self) -> List[sqlite3.Row]:
        cur = self.conn.execute(
            "SELECT * FROM pattern_rules WHERE ignored = 1 ORDER BY id ASC"
        )
        return cur.fetchall()

    def set_pattern_ignored(self, pattern_id: int, ignored: bool) -> bool:
        cur = self.conn.execute(
            "UPDATE pattern_rules SET ignored = ? WHERE id = ?",
            (1 if ignored else 0, pattern_id),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def get_pattern(self, pattern_id: int) -> Optional[sqlite3.Row]:
        cur = self.conn.execute(
            "SELECT * FROM pattern_rules WHERE id = ?",
            (pattern_id,),
        )
        return cur.fetchone()

    def increment_pattern_hit(self, pattern_id: int) -> None:
        self.conn.execute(
            "UPDATE pattern_rules SET hit_count = hit_count + 1 WHERE id = ?",
            (pattern_id,),
        )
        self.conn.commit()


class PatternEngine:
    CACHE_RELEVANT_FIELDS = {
        "terminating_rule_id",
        "effective_block_rule_id",
        "count_rule_ids",
        "count_rule_group_ids",
        "uri",
        "http_method",
        "query_raw",
        "query_keys",
        "cookie_raw",
        "cookie_names",
        "user_agent",
    }

    @staticmethod
    def extract_event_features(event: Dict[str, Any]) -> Dict[str, str]:
        http_request = event.get("httpRequest", {})
        headers = http_request.get("headers", []) or []

        header_map = {}
        for h in headers:
            name = (h.get("name") or "").lower()
            value = h.get("value") or ""
            if name:
                header_map[name] = value

        cookie_raw = header_map.get("cookie", "")
        cookie_names = []
        if cookie_raw:
            for part in cookie_raw.split(";"):
                if "=" in part:
                    cookie_names.append(part.split("=", 1)[0].strip())
                else:
                    cookie_names.append(part.strip())
        cookie_names = sorted([c for c in cookie_names if c])

        query_raw = http_request.get("args", "") or ""
        query_keys = []
        if query_raw:
            for kv in query_raw.split("&"):
                if not kv:
                    continue
                if "=" in kv:
                    query_keys.append(kv.split("=", 1)[0])
                else:
                    query_keys.append(kv)
        query_keys = sorted(set([k for k in query_keys if k]))

        feature_map = {
            "action": str(event.get("action") or ""),
            "terminating_rule_id": str(event.get("terminatingRuleId") or ""),
            "effective_block_rule_id": "",
            "terminating_rule_type": str(event.get("terminatingRuleType") or ""),
            "web_acl_id": str(event.get("webaclId") or ""),
            "uri": str(http_request.get("uri") or ""),
            "http_method": str(http_request.get("httpMethod") or ""),
            "query_raw": query_raw,
            "query_keys": ",".join(query_keys),
            "country": str(http_request.get("country") or event.get("country") or ""),
            "host": str(http_request.get("host") or ""),
            "referer": header_map.get("referer", ""),
            "user_agent": header_map.get("user-agent", ""),
            "cookie_raw": cookie_raw,
            "cookie_names": ",".join(cookie_names),
            "ja3": str(event.get("ja3Fingerprint") or ""),
            "ja4": str(event.get("ja4Fingerprint") or ""),
            "count_rule_ids": "",
            "count_rule_group_ids": "",
        }
        count_rule_ids: List[str] = []
        count_rule_group_ids: List[str] = []
        for group in event.get("ruleGroupList", []) or []:
            group_id = str(group.get("ruleGroupId") or "")
            terminating = group.get("terminatingRule") or {}
            term_rule_id = str(terminating.get("ruleId") or "")
            term_action = str(terminating.get("action") or "").upper()
            if term_rule_id and term_action == "BLOCK" and not feature_map["effective_block_rule_id"]:
                feature_map["effective_block_rule_id"] = term_rule_id
            for r in (group.get("nonTerminatingMatchingRules") or []):
                if (r.get("action") or "").upper() == "COUNT":
                    rid = str(r.get("ruleId") or "")
                    if rid:
                        count_rule_ids.append(rid)
                    if group_id:
                        count_rule_group_ids.append(group_id)

        feature_map["count_rule_ids"] = ",".join(sorted(set(count_rule_ids)))
        feature_map["count_rule_group_ids"] = ",".join(sorted(set(count_rule_group_ids)))
        if not feature_map["effective_block_rule_id"] and str(event.get("action") or "").upper() == "BLOCK":
            feature_map["effective_block_rule_id"] = feature_map["terminating_rule_id"]
        return feature_map

    @staticmethod
    def event_hash(event: Dict[str, Any]) -> str:
        features = PatternEngine.extract_event_features(event)
        return stable_json_hash(features)

    @staticmethod
    def match_conditions(features: Dict[str, str], conditions: List[Dict[str, str]]) -> bool:
        for cond in conditions:
            field = cond.get("field", "")
            operator = cond.get("operator", "")
            value = cond.get("value", "")
            candidate = features.get(field, "")

            if operator == "eq":
                if candidate != value:
                    return False
            elif operator == "contains":
                if value not in candidate:
                    return False
            elif operator == "regex":
                if not re.search(value, candidate):
                    return False
            elif operator == "starts_with":
                if not candidate.startswith(value):
                    return False
            else:
                return False
        return True

    @staticmethod
    def validate_pattern_safety(conditions: List[Dict[str, str]]) -> Tuple[bool, str]:
        if not conditions:
            return False, "empty conditions"
        if len(conditions) < 2:
            return False, "too broad: requires at least 2 conditions"

        fields = {c.get("field", "") for c in conditions}
        ops = {c.get("operator", "") for c in conditions}

        if (
            "effective_block_rule_id" not in fields
            and "terminating_rule_id" not in fields
            and "count_rule_ids" not in fields
            and "count_rule_group_ids" not in fields
        ):
            return False, "too broad: missing rule anchor (effective_block_rule_id/terminating_rule_id/count_rule_ids/count_rule_group_ids)"
        if "uri" not in fields and "query_keys" not in fields and "cookie_names" not in fields:
            return False, "too broad: missing request-shape condition"
        if "regex" in ops:
            for cond in conditions:
                if cond.get("operator") == "regex":
                    val = cond.get("value", "")
                    if val in (".*", ".+", "^.*$"):
                        return False, "too broad regex"
                    try:
                        re.compile(val)
                    except re.error:
                        return False, f"invalid regex: {val}"
        return True, "ok"

    @staticmethod
    def ensure_rule_anchor(
        conditions: List[Dict[str, str]],
        features: Dict[str, str],
    ) -> Tuple[List[Dict[str, str]], Optional[str]]:
        fields = {c.get("field", "") for c in conditions}
        has_anchor = (
            "terminating_rule_id" in fields
            or "effective_block_rule_id" in fields
            or "count_rule_ids" in fields
            or "count_rule_group_ids" in fields
        )
        if has_anchor:
            return conditions, None

        # Prefer BLOCK-specific anchor in BLOCK events.
        effective_block_rule_id = features.get("effective_block_rule_id", "")
        if effective_block_rule_id:
            anchored = list(conditions) + [
                {"field": "effective_block_rule_id", "operator": "eq", "value": effective_block_rule_id}
            ]
            return anchored, "effective_block_rule_id"

        # Prefer COUNT-specific anchor in COUNT-mode-like events.
        count_rule_ids = features.get("count_rule_ids", "")
        if count_rule_ids:
            anchored = list(conditions) + [
                {"field": "count_rule_ids", "operator": "contains", "value": count_rule_ids}
            ]
            return anchored, "count_rule_ids"

        terminating_rule_id = features.get("terminating_rule_id", "")
        if terminating_rule_id:
            anchored = list(conditions) + [
                {"field": "terminating_rule_id", "operator": "eq", "value": terminating_rule_id}
            ]
            return anchored, "terminating_rule_id"

        return conditions, None

    @staticmethod
    def filter_to_cache_relevant_conditions(
        conditions: List[Dict[str, str]],
    ) -> List[Dict[str, str]]:
        filtered: List[Dict[str, str]] = []
        for cond in conditions:
            field = cond.get("field", "")
            if field in PatternEngine.CACHE_RELEVANT_FIELDS:
                filtered.append(cond)
        return filtered

    @staticmethod
    def normalize_conditions(
        conditions: List[Dict[str, str]],
        features: Dict[str, str],
    ) -> List[Dict[str, str]]:
        normalized: List[Dict[str, str]] = []
        for cond in conditions:
            field = cond.get("field", "")
            operator = cond.get("operator", "")
            value = cond.get("value", "")
            if not field or not operator:
                continue

            # In COUNT-mode-like events, terminating_rule_id is often Default_Action.
            # If model confuses rule id with count rule id, drop contradictory condition.
            if (
                field == "terminating_rule_id"
                and features.get("count_rule_ids")
                and value
                and value != features.get("terminating_rule_id", "")
            ):
                continue

            normalized.append({"field": field, "operator": operator, "value": value})

        # deterministic order + dedupe
        unique = {
            (c["field"], c["operator"], c["value"]): c
            for c in normalized
        }
        ordered = sorted(unique.values(), key=lambda c: (c["field"], c["operator"], c["value"]))
        return ordered


class AIClassifier:
    def __init__(self, api_key: str, model: str):
        self.client = OpenAI(api_key=api_key)
        self.model = model

    def classify(self, event: Dict[str, Any], features: Dict[str, str]) -> Dict[str, Any]:
        system_msg = (
            "You analyze AWS WAF events and decide whether it is likely false_positive "
            "or true_positive."
        )
        user_payload = {
            "instructions": {
                "classification_values": ["false_positive", "true_positive"],
                "goal": "Minimize false negatives without creating too-wide cache rules.",
                "pattern_guidance": (
                    "If classification is false_positive, propose 2-5 precise conditions "
                    "that should match similar benign events. Conditions format: "
                    "{field, operator, value}. "
                    "field must be one of: action, terminating_rule_id, terminating_rule_type, "
                    "web_acl_id, uri, http_method, query_raw, query_keys, country, host, referer, "
                    "user_agent, cookie_raw, cookie_names, ja3, ja4, count_rule_ids, "
                    "count_rule_group_ids, effective_block_rule_id. "
                    "operator must be one of: eq, contains, starts_with, regex. "
                    "Focus on WAF-relevant request-shape fields for caching: uri, query_raw/query_keys, "
                    "cookie_raw/cookie_names, user_agent, http_method, plus rule anchors. "
                    "Do NOT use country, host, or referer as primary cache conditions."
                ),
                "anchor_requirement": (
                    "For classification=false_positive, pattern_conditions MUST include at least one rule anchor. "
                    "Rule anchor is one condition with field equal to one of: "
                    "effective_block_rule_id, terminating_rule_id, count_rule_ids, count_rule_group_ids. "
                    "If event action is BLOCK and effective_block_rule_id is present, prefer "
                    "{field:'effective_block_rule_id', operator:'eq', value:<effective_block_rule_id>}. "
                    "If event has non-empty count_rule_ids, prefer anchor {field:'count_rule_ids', operator:'contains', value:<count_rule_ids>}. "
                    "Otherwise use {field:'terminating_rule_id', operator:'eq', value:<terminating_rule_id>}."
                ),
            },
            "event": event,
            "features": features,
            "required_output_schema": {
                "classification": "false_positive|true_positive",
                "confidence": "float_0_1",
                "reason": "short explanation",
                "pattern_conditions": [
                    {"field": "string", "operator": "string", "value": "string"}
                ],
            },
        }
        schema = {
            "name": "waf_false_positive_classification",
            "strict": True,
            "schema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "classification": {
                        "type": "string",
                        "enum": ["false_positive", "true_positive"],
                    },
                    "confidence": {
                        "type": "number",
                        "minimum": 0,
                        "maximum": 1,
                    },
                    "reason": {"type": "string"},
                    "pattern_conditions": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "field": {"type": "string"},
                                "operator": {
                                    "type": "string",
                                    "enum": ["eq", "contains", "starts_with", "regex"],
                                },
                                "value": {"type": "string"},
                            },
                            "required": ["field", "operator", "value"],
                        },
                    },
                },
                "required": ["classification", "confidence", "reason", "pattern_conditions"],
            },
        }

        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_msg},
                {"role": "user", "content": json.dumps(user_payload, ensure_ascii=True)},
            ],
            temperature=0,
            response_format={
                "type": "json_schema",
                "json_schema": schema,
            },
        )
        message = response.choices[0].message
        raw_text = (message.content or "").strip()
        if not raw_text:
            raise ValueError("OpenAI returned empty JSON content")
        parsed = json.loads(raw_text)
        return {
            "raw_text": raw_text,
            "parsed": parsed,
        }


class CloudWatchWatcher:
    def __init__(self, region: str, log_group: str):
        self.client = boto3.client("logs", region_name=region)
        self.log_group = log_group

    def poll_events(
        self,
        start_time_ms: int,
        mode: str,
        next_token: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        filter_pattern = '{ $.action = "BLOCK" }'
        if mode == "COUNT":
            # CloudWatch JSON filter has wildcard selector limits; fetch ALLOW and detect COUNT locally.
            filter_pattern = '{ $.action = "ALLOW" }'
        elif mode == "ALLOW":
            filter_pattern = '{ $.action = "ALLOW" }'

        params = {
            "logGroupName": self.log_group,
            "filterPattern": filter_pattern,
            "limit": 100,
            "interleaved": True,
            "startTime": start_time_ms,
        }
        if next_token:
            params["nextToken"] = next_token
        response = self.client.filter_log_events(**params)
        return response.get("events", []), response.get("nextToken")


def build_cloudwatch_log_link(region: str, log_group: str, log_stream: str) -> str:
    group_encoded = quote_plus(log_group)
    stream_encoded = quote_plus(log_stream)
    return (
        f"https://{region}.console.aws.amazon.com/cloudwatch/home?region={region}"
        f"#logsV2:log-groups/log-group/{group_encoded}/log-events/{stream_encoded}"
    )


def display_rule(features: Dict[str, str]) -> str:
    return (
        features.get("effective_block_rule_id")
        or features.get("count_rule_ids")
        or features.get("terminating_rule_id", "")
    )


def send_slack_alert(
    webhook_url: str,
    region: str,
    log_group: str,
    log_stream: str,
    classification_source: str,
    reason: str,
    event: Dict[str, Any],
    rule: str,
) -> None:
    request = event.get("httpRequest", {})
    req_id = request.get("requestId", "n/a")
    uri = request.get("uri", "")
    method = request.get("httpMethod", "")
    masked_ip = mask_ip(request.get("clientIp", ""))
    cw_link = build_cloudwatch_log_link(region, log_group, log_stream)
    text = (
        ":warning: *WAF false-positive detected*\n"
        f"- source: `{classification_source}`\n"
        f"- rule: `{rule}`\n"
        f"- request: `{method} {uri}`\n"
        f"- requestId: `{req_id}`\n"
        f"- clientIp(masked): `{masked_ip}`\n"
        f"- reason: {reason}\n"
        f"- cloudwatch: {cw_link}"
    )
    resp = requests.post(webhook_url, json={"text": text}, timeout=10)
    if resp.status_code >= 300:
        logger.error("Slack webhook failed: status=%s body=%s", resp.status_code, resp.text)


def emit_false_positive_alert(
    webhook_url: Optional[str],
    region: str,
    log_group: str,
    log_stream: str,
    classification_source: str,
    reason: str,
    event: Dict[str, Any],
    features: Dict[str, str],
) -> bool:
    if webhook_url:
        rule = display_rule(features)
        send_slack_alert(
            webhook_url=webhook_url,
            region=region,
            log_group=log_group,
            log_stream=log_stream,
            classification_source=classification_source,
            reason=reason,
            event=event,
            rule=rule,
        )
        return True

    request = event.get("httpRequest", {})
    uri = request.get("uri", "")
    cw_link = build_cloudwatch_log_link(region, log_group, log_stream)
    rule = display_rule(features)
    event_ts_ms = event.get("timestamp")
    event_ts_iso = ""
    if isinstance(event_ts_ms, (int, float)):
        event_ts_iso = datetime.fromtimestamp(event_ts_ms / 1000, tz=timezone.utc).isoformat()
    logger.warning(
        "False-positive detected (SLACK_WEBHOOK_URL not set): event_ts=%s source=%s uri=%s rule=%s cloudwatch=%s reason=%s",
        event_ts_iso or "n/a",
        classification_source,
        uri,
        rule,
        cw_link,
        reason,
    )
    return False


def event_has_count_match(event: Dict[str, Any]) -> bool:
    top_non_terminating = event.get("nonTerminatingMatchingRules", []) or []
    for r in top_non_terminating:
        if (r.get("action") or "").upper() == "COUNT":
            return True

    for group in event.get("ruleGroupList", []) or []:
        for r in (group.get("nonTerminatingMatchingRules") or []):
            if (r.get("action") or "").upper() == "COUNT":
                return True
    return False


def extract_count_matches(event: Dict[str, Any]) -> List[Dict[str, str]]:
    matches: List[Dict[str, str]] = []
    top_non_terminating = event.get("nonTerminatingMatchingRules", []) or []
    for r in top_non_terminating:
        action = (r.get("action") or "").upper()
        if action == "COUNT":
            matches.append(
                {
                    "scope": "top",
                    "rule_group_id": "",
                    "rule_id": str(r.get("ruleId") or ""),
                    "action": action,
                    "overridden_action": str(r.get("overriddenAction") or ""),
                }
            )

    for group in event.get("ruleGroupList", []) or []:
        group_id = str(group.get("ruleGroupId") or "")
        for r in (group.get("nonTerminatingMatchingRules") or []):
            action = (r.get("action") or "").upper()
            if action == "COUNT":
                matches.append(
                    {
                        "scope": "rule_group",
                        "rule_group_id": group_id,
                        "rule_id": str(r.get("ruleId") or ""),
                        "action": action,
                        "overridden_action": str(r.get("overriddenAction") or ""),
                    }
                )
    return matches


def parse_waf_event(message: str, mode: str) -> Optional[Dict[str, Any]]:
    try:
        event = json.loads(message)
    except json.JSONDecodeError:
        return None
    if not isinstance(event, dict):
        return None
    event_action = (event.get("action") or "").upper()
    if mode == "BLOCK":
        if event_action != "BLOCK":
            return None
    elif mode == "COUNT":
        if not event_has_count_match(event):
            return None
    elif mode == "ALLOW":
        if event_action != "ALLOW":
            return None
    else:
        return None
    return event


def run_watcher() -> None:
    cfg = Config.from_env()
    logger.setLevel(getattr(logging, cfg.log_level, logging.INFO))

    db = CacheDB(cfg.sqlite_path)
    classifier = AIClassifier(cfg.openai_api_key, cfg.openai_model)
    watcher = CloudWatchWatcher(cfg.aws_region, cfg.log_group_name)

    if cfg.startup_from_now_only:
        start_time_ms = int(time.time() * 1000)
    else:
        start_time_ms = int((time.time() - (cfg.startup_lookback_minutes * 60)) * 1000)
    next_token: Optional[str] = None
    metrics_window_start = time.time()
    metrics = {
        "processed": 0,
        "openai_calls": 0,
        "decision_cache_hits": 0,
        "pattern_cache_hits": 0,
        "ignored_pattern_hits": 0,
        "alerts_sent": 0,
        "false_positive": 0,
        "true_positive": 0,
    }

    logger.info(
        "Starting watcher: region=%s log_group=%s poll=%ss model=%s action=%s log_level=%s",
        cfg.aws_region,
        cfg.log_group_name,
        cfg.poll_interval_seconds,
        cfg.openai_model,
        cfg.analyzed_action,
        cfg.log_level,
    )
    logger.info(
        "Reading %s events continuously from start_time_ms=%s startup_from_now_only=%s",
        cfg.analyzed_action,
        start_time_ms,
        cfg.startup_from_now_only,
    )

    while True:
        try:
            now = time.time()
            if now - metrics_window_start >= 60:
                logger.info(
                    "Metrics 60s: processed=%s openai_calls=%s decision_cache_hits=%s "
                    "pattern_cache_hits=%s ignored_pattern_hits=%s false_positive=%s true_positive=%s alerts_sent=%s",
                    metrics["processed"],
                    metrics["openai_calls"],
                    metrics["decision_cache_hits"],
                    metrics["pattern_cache_hits"],
                    metrics["ignored_pattern_hits"],
                    metrics["false_positive"],
                    metrics["true_positive"],
                    metrics["alerts_sent"],
                )
                metrics_window_start = now
                for k in metrics.keys():
                    metrics[k] = 0

            events, token_out = watcher.poll_events(
                start_time_ms=start_time_ms,
                mode=cfg.analyzed_action,
                next_token=next_token,
            )
            if not events:
                logger.debug("No new %s events in this poll cycle", cfg.analyzed_action)
                next_token = token_out
                time.sleep(cfg.poll_interval_seconds)
                continue

            max_seen_ts = start_time_ms
            logger.debug("Fetched %d raw events from CloudWatch", len(events))
            for raw in events:
                raw_message = raw.get("message", "")
                parsed = parse_waf_event(raw_message, cfg.analyzed_action)
                if not parsed:
                    continue
                if cfg.analyzed_action == "COUNT":
                    count_matches = extract_count_matches(parsed)
                    logger.debug("COUNT matches for event: %s", count_matches)

                ts = int(raw.get("timestamp", start_time_ms))
                if ts > max_seen_ts:
                    max_seen_ts = ts

                features = PatternEngine.extract_event_features(parsed)
                ev_hash = PatternEngine.event_hash(parsed)
                metrics["processed"] += 1
                uri = parsed.get("httpRequest", {}).get("uri", "")
                if uri in cfg.ignored_uris:
                    logger.debug("Ignoring configured URI: %s", uri)
                    continue
                logger.debug(
                    "Processing event hash=%s requestId=%s rule=%s uri=%s",
                    ev_hash[:12],
                    parsed.get("httpRequest", {}).get("requestId", "n/a"),
                    parsed.get("terminatingRuleId", ""),
                    uri,
                )
                existing = db.get_decision_for_event_hash(ev_hash)
                if existing:
                    metrics["decision_cache_hits"] += 1
                    rule = display_rule(features)
                    logger.info(
                        "Decision cache hit hash=%s classification=%s uri=%s rule=%s",
                        ev_hash[:12],
                        existing["classification"],
                        uri,
                        rule,
                    )
                    if existing["classification"] == "false_positive":
                        metrics["false_positive"] += 1
                        emitted_to_slack = emit_false_positive_alert(
                            webhook_url=cfg.slack_webhook_url,
                            region=cfg.aws_region,
                            log_group=cfg.log_group_name,
                            log_stream=raw.get("logStreamName", ""),
                            classification_source="decision-cache",
                            reason=existing["reason"] or "cached decision",
                            event=parsed,
                            features=features,
                        )
                        if emitted_to_slack:
                            metrics["alerts_sent"] += 1
                        logger.debug("False-positive alert emitted from decision-cache hash=%s", ev_hash[:12])
                    else:
                        metrics["true_positive"] += 1
                    continue
                logger.debug("Decision cache miss hash=%s", ev_hash[:12])

                ignored_pattern_hit = False
                for pattern in db.list_ignored_patterns():
                    conditions = json.loads(pattern["conditions_json"])
                    if PatternEngine.match_conditions(features, conditions):
                        ignored_pattern_hit = True
                        metrics["ignored_pattern_hits"] += 1
                        db.increment_pattern_hit(int(pattern["id"]))
                        rule = display_rule(features)
                        logger.info(
                            "Ignored pattern hit hash=%s pattern_id=%s uri=%s rule=%s",
                            ev_hash[:12],
                            int(pattern["id"]),
                            uri,
                            rule,
                        )
                        db.save_decision(
                            event_hash=ev_hash,
                            classification="ignored",
                            confidence=1.0,
                            reason=f"Ignored pattern #{int(pattern['id'])}",
                            source="ignore-pattern-cache",
                            matched_rule_id=int(pattern["id"]),
                            raw_event_json=raw_message,
                            ai_response_json=None,
                        )
                        break
                if ignored_pattern_hit:
                    continue

                matched_pattern_id = None
                matched_pattern_reason = None
                matched_pattern_classification = None
                for pattern in db.list_patterns("true_positive"):
                    conditions = json.loads(pattern["conditions_json"])
                    if PatternEngine.match_conditions(features, conditions):
                        matched_pattern_id = int(pattern["id"])
                        matched_pattern_reason = pattern["reason"]
                        matched_pattern_classification = "true_positive"
                        db.increment_pattern_hit(matched_pattern_id)
                        break
                if matched_pattern_id is None:
                    for pattern in db.list_patterns("false_positive"):
                        conditions = json.loads(pattern["conditions_json"])
                        if PatternEngine.match_conditions(features, conditions):
                            matched_pattern_id = int(pattern["id"])
                            matched_pattern_reason = pattern["reason"]
                            matched_pattern_classification = "false_positive"
                            db.increment_pattern_hit(matched_pattern_id)
                            break

                if matched_pattern_id is not None:
                    metrics["pattern_cache_hits"] += 1
                    rule = display_rule(features)
                    logger.info(
                        "Pattern cache hit hash=%s pattern_id=%s classification=%s uri=%s rule=%s",
                        ev_hash[:12],
                        matched_pattern_id,
                        matched_pattern_classification,
                        uri,
                        rule,
                    )
                    matched_rule = display_rule(features)
                    reason = (
                        f"Pattern cache hit #{matched_pattern_id} "
                        f"({matched_pattern_classification}) for rule={matched_rule}"
                    )
                    db.save_decision(
                        event_hash=ev_hash,
                        classification=matched_pattern_classification,
                        confidence=1.0,
                        reason=reason,
                        source="pattern-cache",
                        matched_rule_id=matched_pattern_id,
                        raw_event_json=raw_message,
                        ai_response_json=None,
                    )
                    if matched_pattern_classification == "false_positive":
                        metrics["false_positive"] += 1
                        emitted_to_slack = emit_false_positive_alert(
                            webhook_url=cfg.slack_webhook_url,
                            region=cfg.aws_region,
                            log_group=cfg.log_group_name,
                            log_stream=raw.get("logStreamName", ""),
                            classification_source="pattern-cache",
                            reason=reason,
                            event=parsed,
                            features=features,
                        )
                        if emitted_to_slack:
                            metrics["alerts_sent"] += 1
                        logger.debug("False-positive alert emitted from pattern-cache hash=%s", ev_hash[:12])
                    else:
                        metrics["true_positive"] += 1
                    continue
                logger.debug("Pattern cache miss hash=%s", ev_hash[:12])

                try:
                    logger.debug("Calling OpenAI for hash=%s", ev_hash[:12])
                    metrics["openai_calls"] += 1
                    ai_result = classifier.classify(parsed, features)
                except RateLimitError as exc:
                    logger.warning("OpenAI rate limit hit: %s", exc)
                    continue
                except APIStatusError as exc:
                    code = getattr(exc, "status_code", None)
                    body = getattr(exc, "response", None)
                    body_text = str(body) if body else str(exc)
                    if code in (402, 429) and (
                        "insufficient_quota" in body_text
                        or "billing_hard_limit_reached" in body_text
                    ):
                        logger.error("OpenAI token/quota exhausted: %s", body_text)
                    else:
                        logger.error("OpenAI API status error: %s", body_text)
                    continue
                except APIError as exc:
                    message = str(exc)
                    if "insufficient_quota" in message or "billing_hard_limit_reached" in message:
                        logger.error("OpenAI token/quota exhausted: %s", message)
                    else:
                        logger.error("OpenAI API error: %s", message)
                    continue
                except Exception as exc:
                    logger.error("OpenAI response parse/classification error: %s", exc)
                    continue

                parsed_ai = ai_result["parsed"]
                classification = parsed_ai.get("classification", "true_positive")
                confidence = float(parsed_ai.get("confidence", 0.0))
                reason = parsed_ai.get("reason", "")
                pattern_conditions = parsed_ai.get("pattern_conditions", [])
                rule = display_rule(features)
                logger.info(
                    "OpenAI decision hash=%s classification=%s confidence=%.3f uri=%s rule=%s",
                    ev_hash[:12],
                    classification,
                    confidence,
                    uri,
                    rule,
                )
                if classification == "false_positive":
                    metrics["false_positive"] += 1
                else:
                    metrics["true_positive"] += 1

                ai_payload_to_save = ai_result["raw_text"] if cfg.save_ai_payloads else None
                db.save_decision(
                    event_hash=ev_hash,
                    classification=classification,
                    confidence=confidence,
                    reason=reason,
                    source="openai",
                    matched_rule_id=None,
                    raw_event_json=raw_message,
                    ai_response_json=ai_payload_to_save,
                )

                created_pattern_id = None
                if isinstance(pattern_conditions, list):
                    pattern_conditions = PatternEngine.filter_to_cache_relevant_conditions(pattern_conditions)
                    pattern_conditions = PatternEngine.normalize_conditions(pattern_conditions, features)
                    pattern_conditions, injected_anchor = PatternEngine.ensure_rule_anchor(
                        pattern_conditions,
                        features,
                    )
                    # Re-normalize after potential anchor injection for stable dedupe/order.
                    pattern_conditions = PatternEngine.normalize_conditions(pattern_conditions, features)
                    if injected_anchor:
                        logger.debug(
                            "Injected missing rule anchor=%s for hash=%s",
                            injected_anchor,
                            ev_hash[:12],
                        )
                    ok, why = PatternEngine.validate_pattern_safety(pattern_conditions)
                    if ok:
                        created_pattern_id = db.create_pattern_rule(
                            classification=classification,
                            reason=reason,
                            conditions=pattern_conditions,
                        )
                        logger.debug(
                            "Stored new pattern pattern_id=%s classification=%s hash=%s conditions=%s",
                            created_pattern_id,
                            classification,
                            ev_hash[:12],
                            pattern_conditions,
                        )
                    else:
                        logger.warning("AI pattern rejected (%s): %s", why, pattern_conditions)

                source = "openai"
                if created_pattern_id:
                    source = f"openai+pattern#{created_pattern_id}"

                if classification == "false_positive":
                    emitted_to_slack = emit_false_positive_alert(
                        webhook_url=cfg.slack_webhook_url,
                        region=cfg.aws_region,
                        log_group=cfg.log_group_name,
                        log_stream=raw.get("logStreamName", ""),
                        classification_source=source,
                        reason=reason,
                        event=parsed,
                        features=features,
                    )
                    if emitted_to_slack:
                        metrics["alerts_sent"] += 1
                    logger.debug("False-positive alert emitted from %s hash=%s", source, ev_hash[:12])
                else:
                    logger.debug("Event classified as true_positive hash=%s source=%s", ev_hash[:12], source)

            start_time_ms = max_seen_ts + 1
            next_token = token_out
            time.sleep(cfg.poll_interval_seconds)
        except KeyboardInterrupt:
            logger.info("Interrupted, exiting.")
            break
        except Exception as exc:
            logger.exception("Unexpected loop error: %s", exc)
            time.sleep(cfg.poll_interval_seconds)


def run_pattern_cli(args: argparse.Namespace) -> int:
    db_path = os.getenv("SQLITE_PATH", "./waf_fp_cache.db")
    db = CacheDB(db_path)

    if args.patterns_command == "list":
        rows: List[sqlite3.Row]
        if args.classification == "all":
            rows = db.conn.execute("SELECT * FROM pattern_rules ORDER BY id ASC").fetchall()
        elif args.classification == "ignored":
            rows = db.list_ignored_patterns()
        else:
            rows = db.list_patterns(args.classification, include_ignored=True)
        for row in rows:
            print(
                json.dumps(
                    {
                        "id": int(row["id"]),
                        "classification": row["classification"],
                        "ignored": bool(row["ignored"]),
                        "hit_count": int(row["hit_count"]),
                        "reason": row["reason"],
                        "conditions": json.loads(row["conditions_json"]),
                    },
                    ensure_ascii=True,
                )
            )
        return 0

    if args.patterns_command == "list-ignored":
        rows = db.list_ignored_patterns()
        for row in rows:
            print(
                json.dumps(
                    {
                        "id": int(row["id"]),
                        "classification": row["classification"],
                        "ignored": bool(row["ignored"]),
                        "hit_count": int(row["hit_count"]),
                        "reason": row["reason"],
                        "conditions": json.loads(row["conditions_json"]),
                    },
                    ensure_ascii=True,
                )
            )
        return 0

    if args.patterns_command == "list-active":
        rows = db.conn.execute(
            "SELECT * FROM pattern_rules WHERE ignored = 0 ORDER BY id ASC"
        ).fetchall()
        for row in rows:
            print(
                json.dumps(
                    {
                        "id": int(row["id"]),
                        "classification": row["classification"],
                        "ignored": bool(row["ignored"]),
                        "hit_count": int(row["hit_count"]),
                        "reason": row["reason"],
                        "conditions": json.loads(row["conditions_json"]),
                    },
                    ensure_ascii=True,
                )
            )
        return 0

    if args.patterns_command == "ignore":
        ok = db.set_pattern_ignored(args.id, True)
        if not ok:
            print(f"Pattern id={args.id} not found")
            return 1
        print(f"Pattern id={args.id} marked as ignored")
        return 0

    if args.patterns_command == "show":
        row = db.get_pattern(args.id)
        if row is None:
            print(f"Pattern id={args.id} not found")
            return 1
        print(
            json.dumps(
                {
                    "id": int(row["id"]),
                    "classification": row["classification"],
                    "ignored": bool(row["ignored"]),
                    "hit_count": int(row["hit_count"]),
                    "reason": row["reason"],
                    "conditions": json.loads(row["conditions_json"]),
                },
                ensure_ascii=True,
            )
        )
        return 0

    if args.patterns_command == "unignore":
        ok = db.set_pattern_ignored(args.id, False)
        if not ok:
            print(f"Pattern id={args.id} not found")
            return 1
        print(f"Pattern id={args.id} removed from ignored state")
        return 0

    return 1


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="WAF false-positive watcher and pattern CLI")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("run", help="Run watcher loop (default)")

    patterns = subparsers.add_parser("patterns", help="Manage cached patterns")
    pattern_sub = patterns.add_subparsers(dest="patterns_command", required=True)

    list_cmd = pattern_sub.add_parser("list", help="List patterns")
    list_cmd.add_argument(
        "--classification",
        choices=["all", "false_positive", "true_positive", "ignored"],
        default="all",
        help="Filter pattern list by classification",
    )

    pattern_sub.add_parser("list-ignored", help="List only ignored patterns")
    pattern_sub.add_parser("list-active", help="List only active (non-ignored) patterns")

    ignore_cmd = pattern_sub.add_parser("ignore", help="Mark pattern as ignored")
    ignore_cmd.add_argument("--id", type=int, required=True, help="Pattern ID")

    show_cmd = pattern_sub.add_parser("show", help="Show one pattern by ID")
    show_cmd.add_argument("--id", type=int, required=True, help="Pattern ID")

    unignore_cmd = pattern_sub.add_parser("unignore", help="Remove ignored mark from pattern")
    unignore_cmd.add_argument("--id", type=int, required=True, help="Pattern ID")
    return parser


def main() -> None:
    load_dotenv()
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.command in (None, "run"):
        run_watcher()
        return

    if args.command == "patterns":
        raise SystemExit(run_pattern_cli(args))


if __name__ == "__main__":
    main()
