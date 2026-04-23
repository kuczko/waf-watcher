# WAF False-Positive Watcher (Python)

## Why this tool is useful

After enabling WAF `BLOCK` actions, it is common to discover only later that valid business traffic gets blocked.
This tool continuously monitors WAF logs and alerts when requests that should pass are likely false positives.
It helps teams detect post-deployment breakages early and react before users are impacted for long periods.

This script runs continuously and:
- reads AWS WAF logs from CloudWatch Logs,
- analyzes events based on `ANALYZED_ACTION` mode (default: `BLOCK`),
- classifies each event with OpenAI (`false_positive` / `true_positive`),
- stores decisions and reusable patterns in a local SQLite database,
- sends an alert for every `false_positive` (Slack or log fallback),
- logs an error when OpenAI quota/token limits are exhausted.

## Installation

### Requirements

- Python 3.12+ (tested with Python 3.14)
- AWS credentials with access to read CloudWatch Logs for the configured WAF log group

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Fill in `.env`:
- `AWS_REGION`
- `CLOUDWATCH_LOG_GROUP`
- `OPENAI_API_KEY`
- `SLACK_WEBHOOK_URL` (optional; if missing, false positives are logged to stdout/stderr)
- `ANALYZED_ACTION` (`BLOCK`, `COUNT`, or `ALLOW`)
- `LOG_LEVEL` (`INFO` or `DEBUG`)
- `STARTUP_FROM_NOW_ONLY` (`true` by default; process only new events after startup)
- `IGNORED_URIS` (optional comma-separated URI list to skip, e.g. `/health,/internal/ping`)

## Run

```bash
python waf_false_positive_watcher.py
```

## Pattern Ignorelist (CLI)

You can mark cached patterns as ignored so matching events trigger no action:
- no OpenAI call
- no Slack/log false-positive alert
- decision stored as `ignored`

Examples:

```bash
# List all cached patterns
python waf_false_positive_watcher.py patterns list

# List only ignored patterns
python waf_false_positive_watcher.py patterns list --classification ignored

# List only ignored patterns (shortcut)
python waf_false_positive_watcher.py patterns list-ignored

# List only active (non-ignored) patterns
python waf_false_positive_watcher.py patterns list-active

# Mark a pattern as ignored
python waf_false_positive_watcher.py patterns ignore --id 12

# Show one pattern details
python waf_false_positive_watcher.py patterns show --id 12

# Remove ignored flag
python waf_false_positive_watcher.py patterns unignore --id 12
```

## Cache behavior

There are two cache levels:

1. **Decision cache** (`decisions`)  
   For identical event fingerprints (normalized request + WAF metadata), the decision is reused without another OpenAI call.

2. **Pattern cache** (`pattern_rules`)  
   For new events, the script tries to match stored conditions (for example: rule anchor + URI/query/cookie shape) and reuse the previous classification.

### Pattern safety controls

The model can propose pattern conditions, but the script rejects patterns that are too broad:
- minimum 2 conditions,
- at least one rule anchor (`effective_block_rule_id`, `terminating_rule_id`, `count_rule_ids`, or `count_rule_group_ids`),
- at least one request-shape field (`uri`, `query_keys`, or `cookie_names`),
- rejects overly broad regex values like `.*`.

This keeps matching specific enough while still enabling cost-saving cache hits.

## Alerts

### Slack enabled (`SLACK_WEBHOOK_URL` set)
Each false positive alert includes:
- source (`openai`, `pattern-cache`, `decision-cache`),
- request method + URI,
- request ID,
- masked client IP,
- CloudWatch link,
- reason.

### Slack disabled (`SLACK_WEBHOOK_URL` missing)
A warning log is emitted for each false positive with:
- event timestamp,
- source,
- URI,
- effective rule,
- CloudWatch link,
- reason.

## Operational notes

- No TTL expiration for decisions/patterns (as requested).
- No batching: one OpenAI call per uncached event.
- Request payloads are sent to OpenAI without masking (except IP masking in alerts).
- For pre-blocking tests, use `ANALYZED_ACTION=COUNT`.
- In `COUNT` mode, the script fetches `ALLOW` events and detects `COUNT` matches locally (CloudWatch filter wildcard limitation workaround).
- Use `LOG_LEVEL=DEBUG` for deep diagnostics.
- If you need historical replay on startup, set `STARTUP_FROM_NOW_ONLY=false` and use `STARTUP_LOOKBACK_MINUTES`.
