#!/usr/bin/env bash
set -uo pipefail

ARGS=(scan "$TARGET" --format "$FORMAT")
[ -n "$FAIL_ON" ] && ARGS+=(--fail-on "$FAIL_ON")
[ -n "$ROUTES" ] && ARGS+=(--routes "$ROUTES")
[ -n "$OUTPUT" ] && ARGS+=(--output "$OUTPUT")
[ -n "$CONFIG" ] && ARGS+=(--config "$CONFIG")
[ -n "$BASELINE" ] && ARGS+=(--baseline "$BASELINE")
[ "${ALLOW_EXTERNAL:-}" = "true" ] && ARGS+=(--allow-external)
[ -n "${ONLY:-}" ] && ARGS+=(--only "$ONLY")
[ -n "${EXCLUDE:-}" ] && ARGS+=(--exclude "$EXCLUDE")
[ "${PASSIVE:-}" = "true" ] && ARGS+=(--passive)
# A push to the base branch has nothing to compare with, so it scans everything.
case "${GITHUB_EVENT_NAME:-}" in
  pull_request*) [ -n "${CHANGED:-}" ] && ARGS+=(--changed "$CHANGED") ;;
esac
[ -n "${HAR:-}" ] && ARGS+=(--har "$HAR")
[ "${PROOF:-}" = "true" ] && ARGS+=(--proof)

REPORT=$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/pentry-report.XXXXXXXX") || exit 2
trap 'rm -f -- "$REPORT" "$REPORT.comment"' EXIT
if [ "$SUMMARY" = "true" ] || [ "$COMMENT" = "true" ]; then
  ARGS+=(--summary "$REPORT")
fi

# The publishing step alone needs the comment token.
(unset GH_TOKEN; npx --yes "@red_official/pentry@${PENTRY_VERSION}" "${ARGS[@]}")
CODE=$?

post_comment() {
  local pr marker legacy body ids existing run_url
  pr=$(node -p 'const p = require(process.env.GITHUB_EVENT_PATH).pull_request; p?.head?.repo?.fork ? "" : p?.number ?? ""') || return 1
  if [ -z "$pr" ]; then
    echo "Skipping the comment outside same-repository pull requests."
    return 0
  fi

  # Keep private target URLs out of the published comment, including its HTML marker.
  marker="<!-- pentry-report $(node -p 'require("node:crypto").createHash("sha256").update(process.env.TARGET).digest("hex")') -->"
  legacy="<!-- pentry-report $(printf '%s' "$TARGET" | tr -cd 'A-Za-z0-9:/._') -->"
  run_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
  body="$REPORT.comment"
  {
    echo "$marker"
    # Avoid broken UTF-8 and unclosed Markdown when a review exceeds the comment limit.
    if [ "$(wc -c <"$REPORT")" -gt 60000 ]; then
      node -e 'const text=require("node:fs").readFileSync(process.argv[1],"utf8"); console.log(text.split("<details>")[0].split("\n").slice(0, 8).join("\n").slice(0, 4000))' "$REPORT" || return 1
      printf '\n_Additional details omitted from this comment._\n'
    else
      cat "$REPORT" || return 1
    fi
    printf '\n[View workflow run](%s)\n' "$run_url"
  } >"$body" || return 1

  # Match bot-authored comments only. Never replace a reviewer's own comment.
  ids=$(gh api "repos/$GITHUB_REPOSITORY/issues/$pr/comments" --paginate \
    --jq ".[] | select(.user.type == \"Bot\" and (.body | startswith(\"$marker\") or startswith(\"$legacy\"))) | .id") || return 1
  existing=${ids%%$'\n'*}
  if [ -n "$existing" ]; then
    gh api -X PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$existing" -F "body=@$body" >/dev/null
  else
    gh api -X POST "repos/$GITHUB_REPOSITORY/issues/$pr/comments" -F "body=@$body" >/dev/null
  fi
}

if [ "$SUMMARY" = "true" ] || [ "$COMMENT" = "true" ]; then
  # An interrupted CLI can leave a partial summary. Keep genuine incomplete reports.
  if { [ ! -s "$REPORT" ] && [ "$CODE" -ne 0 ]; } ||
     { [ "$CODE" -gt 1 ] && ! grep -q '^\*\*Incomplete run\*\*' "$REPORT"; }; then
    printf '## Pentry security report\n\n**Incomplete run** · Pentry could not finish. Review the workflow log.\n' >"$REPORT"
  fi
  if [ ! -s "$REPORT" ]; then
    echo "::notice::No Markdown report was written. Summaries and PR comments need @red_official/pentry 1.1.2 or later."
  else
    if [ "$SUMMARY" = "true" ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
      cat "$REPORT" >>"$GITHUB_STEP_SUMMARY"
    fi
    if [ "$COMMENT" = "true" ]; then
      post_comment || echo "::warning::Pentry could not update the PR comment. Check pull-requests: write permission."
    fi
  fi
fi

exit "$CODE"
