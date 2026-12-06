## Summary

- What changed and why?

## Security & Fail-Closed Checklist

- [ ] No new external runtime dependencies added to `wardkey/`
- [ ] Security boundaries remain fail-closed (`defaultDecision: deny`, `O_NOFOLLOW`, constant-time comparisons)
- [ ] Synthetic test tokens/IPs are runtime-assembled and hygiene checks report `0` findings
- [ ] Tests added/updated for both allow and deny paths

## Verification

- [ ] `python3 -B -m unittest discover -s tests -v`
- [ ] `mypy --strict wardkey tests`
