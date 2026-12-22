# Convenience snippet: paste inline in a shell startup file above interactive-only code.
# Do not source this file: return would end only this snippet, not the caller.
if [ -n "${ANTIGRAVITY_RESOLVING_ENVIRONMENT:-}" ] || [ "${TERM:-}" = "dumb" ]; then
  return 0 2>/dev/null || exit 0
fi
case "$-" in
  *i*) ;;
  *) return 0 2>/dev/null || exit 0 ;;
esac
