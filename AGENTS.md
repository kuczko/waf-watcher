# Project Agent Guidelines

## Scope
- This project analyzes AWS WAF logs, classifies events, caches decisions, and emits false-positive alerts.
- Keep changes focused on reliability, cost control, and operational clarity.

## Safety And Privacy
- Never hardcode customer-specific URIs, rule IDs, hostnames, or webhook URLs.
- Keep tenant-specific behavior in environment variables and document it in `.env.example`.
- Never commit secrets or local runtime artifacts.

## Change Discipline
- Prefer minimal targeted changes over broad refactors.
- Preserve existing behavior unless the requested change requires otherwise.
- When adding new config options, update both `.env.example` and `README.md`.

## Testing And Validation
- Add or update tests when changing parser, pattern, cache, or alert logic.
- Run tests before finishing and report the result.
- Keep logs operationally useful at `INFO` for key decisions and cache hits.

## Release Readiness
- Ensure tests pass.
- Ensure docs reflect current behavior.
- Ensure no local environment files (`.env`, `.venv`, local DB) are included.
