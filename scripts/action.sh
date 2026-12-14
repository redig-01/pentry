#!/usr/bin/env bash
set -uo pipefail

ARGS=(scan "$TARGET" --fail-on "$FAIL_ON" --format "$FORMAT")
[ -n "$ROUTES" ] && ARGS+=(--routes "$ROUTES")
[ -n "$OUTPUT" ] && ARGS+=(--output "$OUTPUT")
[ -n "$CONFIG" ] && ARGS+=(--config "$CONFIG")
[ -n "$BASELINE" ] && ARGS+=(--baseline "$BASELINE")

REPORT="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/pentry-report-$$.md"
rm -f "$REPORT"
if [ "$SUMMARY" = "true" ] || [ "$COMMENT" = "true" ]; then
  ARGS+=(--summary "$REPORT")
fi

npx --yes "@red_official/pentry@${PENTRY_VERSION}" "${ARGS[@]}"
CODE=$?

post_comment() {
  local pr marker body existing run_url
  pr=$(node -p "require(process.env.GITHUB_EVENT_PATH).pull_request?.number ?? ''")
  if [ -z "$pr" ]; then
    echo "Not a pull request event; skipping the PR comment."
    return 0
  fi

  marker="<!-- pentry-report $(printf '%s' "$TARGET" | tr -cd 'A-Za-z0-9:/._') -->"
  run_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
  body="$REPORT.comment"
  {
    echo "$marker"
    # GitHub's comment limit is 65536 characters.
    if [ "$(wc -c <"$REPORT")" -gt 60000 ]; then
      head -c 60000 "$REPORT"
      printf '\n\n</details>\n\n_Report truncated. The full report is in the [job summary](%s)._\n' "$run_url"
    else
      cat "$REPORT"
    fi
  } >"$body"

  existing=$(gh api "repos/$GITHUB_REPOSITORY/issues/$pr/comments" --paginate \
    --jq ".[] | select(.body | startswith(\"$marker\")) | .id" | head -n 1) || return 1

  if [ -n "$existing" ]; then
    gh api -X PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$existing" -F "body=@$body" >/dev/null
  else
    gh api -X POST "repos/$GITHUB_REPOSITORY/issues/$pr/comments" -F "body=@$body" >/dev/null
  fi
}

if [ -s "$REPORT" ]; then
  if [ "$SUMMARY" = "true" ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    cat "$REPORT" >>"$GITHUB_STEP_SUMMARY"
  fi
  if [ "$COMMENT" = "true" ]; then
    post_comment ||
      echo "::warning::Pentry could not post the PR comment. The job needs 'pull-requests: write', and pull requests from forks get a read-only token."
  fi
elif [ "$SUMMARY" = "true" ] || [ "$COMMENT" = "true" ]; then
  echo "::notice::No Markdown report was written. Summaries and PR comments need @red_official/pentry 1.1.2 or later."
fi

exit "$CODE"
