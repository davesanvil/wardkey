# Agent Instructions (`wardkey`)

1. Keep `wardkey` pure Python stdlib (`dependencies = []`) and `mypy --strict` clean.
2. Never fail open on missing `readOnlyHint` annotations or malformed allowlist JSON.
3. Verify `python3 -B -m unittest discover -s tests -v` and hygiene checks before completing work.
