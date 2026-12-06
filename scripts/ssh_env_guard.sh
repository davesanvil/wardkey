#!/usr/bin/env bash
# Guard ~/.bashrc or ~/.zshrc login banners/TUIs so non-interactive SSH environment
# resolvers (such as ANTIGRAVITY_RESOLVING_ENVIRONMENT=1) never hang or corrupt JSON/env output.

if [ -n "${ANTIGRAVITY_RESOLVING_ENVIRONMENT:-}" ] || [ "${TERM:-}" = "dumb" ]; then
  return 0 2>/dev/null || exit 0
fi
case "$-" in
  *i*) ;;
  *) return 0 2>/dev/null || exit 0 ;;
esac
