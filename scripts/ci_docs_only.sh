#!/usr/bin/env bash
# Print docs_only=true when a pull request changes nothing but Markdown files
# and images under docs/, else docs_only=false. Appends to $GITHUB_OUTPUT when
# it is set. Any other event (a push to main, a release call) is never
# documentation only. Needs a checkout with the base commit (fetch-depth: 0).
set -euo pipefail
docs_only=false
if [ "${EVENT:-}" = pull_request ]; then
  files="$(git diff --name-only "$BASE...$HEAD")"
  if [ -n "$files" ] && ! grep -vqE '(\.md$|^docs/.*\.(png|jpe?g|gif|svg)$)' <<< "$files"; then
    docs_only=true
  fi
fi
echo "docs_only=$docs_only"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "docs_only=$docs_only" >> "$GITHUB_OUTPUT"
fi
