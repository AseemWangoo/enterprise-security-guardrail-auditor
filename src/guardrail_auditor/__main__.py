"""Allow ``python -m guardrail_auditor`` to start the app (or run any CLI subcommand)."""

from guardrail_auditor.cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
