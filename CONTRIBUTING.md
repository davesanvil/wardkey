# Contributing to wardkey

Thank you for helping harden `wardkey`.

## Core Invariants

1. **Zero external runtime dependencies.** Production code in `wardkey/` must use the Python 3.11+ standard library only.
2. **Fail closed.** Unknown methods, missing `annotations` (`readOnlyHint` / `destructiveHint`), JSON-RPC batch arrays, symlinked config files (`O_NOFOLLOW`), and invalid credentials must be denied by default.
3. **Strict typing.** All code in `wardkey/` and `tests/` must pass `mypy --strict`.
4. **Hygiene-clean commits and fixtures.** Never commit real credentials, private IPs, personal email addresses, or unapproved external URLs. Assemble synthetic test secrets and IPs at runtime so scanners stay at zero findings.

## Local Verification

Run these checks before opening a pull request:

```bash
python3 -B -m unittest discover -s tests -v
mypy --strict wardkey tests
```

## Pull Requests

- Keep changes small, focused, and accompanied by tests covering both allow and deny paths.
- Use a GitHub noreply commit email and avoid co-author or generator trailers.
- Report security vulnerabilities privately per [`SECURITY.md`](SECURITY.md) rather than in public issues.
