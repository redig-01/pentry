# Distribution review for 1.1.2

## Repository metadata

[repository.json](repository.json) contains the suggested GitHub description and topics.

## Workflow badge

Use a dedicated Pentry workflow so the badge reflects the result of the security
job. Replace OWNER, REPO, the workflow filename and branch with your values.
The badge reports workflow status, including setup errors and the configured
failure threshold.

```md
[![Pentry workflow](https://github.com/OWNER/REPO/actions/workflows/pentry.yml/badge.svg?branch=main)](https://github.com/OWNER/REPO/actions/workflows/pentry.yml)
```

## GitHub Marketplace draft

**Pentry — Security tests for your app**

Run security regression tests against a local Node.js app in GitHub Actions.
Set a failure threshold, review results in the job summary and optionally keep
one report comment up to date on each pull request.

Suggested category: Security. Use the repository's root action metadata. Confirm
the release includes the action script and published npm version before enabling
the Marketplace listing. Check the listing preview and account eligibility on
GitHub. A standard GitHub release alone does not publish a Marketplace listing.

## Short npm name

The launcher in `short-name/` is intentionally private until the unscoped name
is available and ownership is verified. It has its own manifest and no release
trigger. Confirm the scoped version is published first. Review the packed files
and set up publishing permissions separately for the new name. Keep the scoped
package in public instructions until the launcher is installed and verified.
Do not install both as direct dependencies in one app because both provide the
same executable.

## Community listing drafts

- Node.js testing lists — [Pentry](https://github.com/redig-01/pentry) checks a
  running Node.js app for security regressions from Vitest, Jest or node:test.
- Actions security lists — [Pentry](https://github.com/redig-01/pentry) adds
  security test results to the GitHub Actions job summary and can fail a build
  at a chosen severity.

Check each project's contribution rules and disclose maintainership before
submitting. No listings are submitted by the build.

## Local tooling

Build the optional CLI image from the repository root with
`docker build -f distribution/Dockerfile -t pentry:local .`. Verify the version
with `docker run --rm --network none pentry:local --version`. The image uses
a non-root user. Container localhost refers to the container itself.

The [VS Code extension](vscode/) reviews an existing JSON report offline.
Both integrations are separate from the npm package and its release workflow.
