# Contributing to Pentry

Thanks for helping make Pentry better. This guide covers how to get set up and
what we look for in contributions.

## Ways to contribute

- **New checks.** See [Adding a built-in check](#adding-a-built-in-check).
- **Bug fixes** and **false-positive reports.** A reproducible false positive is
  a high-priority bug.
- **Docs.**
- **Performance and DX** improvements.

## Getting set up

```bash
git clone https://github.com/redig-01/pentry
cd pentry
npm install
```

Common scripts:

| Command              | What it does                        |
| -------------------- | ----------------------------------- |
| `npm run build`      | Build with tsup (ESM + CJS + types) |
| `npm test`           | Run the test suite                  |
| `npm run test:watch` | Watch mode                          |
| `npm run typecheck`  | `tsc --noEmit`                      |
| `npm run lint`       | ESLint                              |
| `npm run format`     | Prettier write                      |

Requires Node.js 18+.

## Project principles

Read these before proposing changes. They decide what gets merged:

1. **Zero runtime dependencies.** PRs that add a production dependency will be
   declined unless there's no reasonable alternative. Dev dependencies are fine.
2. **Precision over coverage.** A new check must explain how it avoids false
   positives. Fewer reliable checks beat many noisy ones.
3. **Every finding carries evidence.** Attach the request/response that proves it.
4. **Non-destructive only.** No brute-forcing, resource exhaustion, or state
   changes.

## Adding a built-in check

1. Add `src/checks/<id>.ts` exporting a `Check`, and register it in
   `builtInChecks` in `src/checks/index.ts` (passive checks first).
2. The `id` is kebab-case and permanent: it appears in fingerprints, `--only`,
   JSON and SARIF output.
3. Build findings with `ctx.finding()`. Each needs `evidence: res.evidence`, a
   concrete `remediation`, `references`, and a `key` that's unique within the
   check and target so fingerprints stay stable.
4. Keep `high`/`critical` for issues that are exploitable on their own.
   Fingerprinting and missing defense-in-depth headers are `low` or `info`.
5. Write down what safe configuration could look like a finding, and how the
   check avoids flagging it. A 200 status alone is never proof.
6. Add a vulnerable and a safe case to `test/checks.test.ts`, scanning through
   `scan({ checks: ['<id>'] })`. If it fits, plant the issue in
   `examples/vulnerable-app` and regenerate `expected-findings.json`.
7. Document it in `docs/checks.md` and the README check table.

## Submitting a change

1. Fork and create a branch (`feat/cors-preflight`, `fix/cookie-parsing`).
2. Add or update tests. Checks need a positive (vulnerable) and negative (safe)
   fixture case.
3. Run `npm run typecheck && npm run lint && npm test` locally.
4. Update docs: the [checks reference](./docs/checks.md) for new checks, and the
   [CHANGELOG](./CHANGELOG.md) under "Unreleased".
5. Open a PR using the template. Describe the security issue, and for checks,
   explain the false-positive controls.

## Releasing (maintainers)

1. Move the `Unreleased` CHANGELOG entries into a new version section.
2. Bump `version` in `package.json` (`npm version X.Y.Z --no-git-tag-version`).
   The CLI reads its version from there at build time.
3. Commit, then `git tag vX.Y.Z && git push origin vX.Y.Z`. The release workflow
   tests, builds, and publishes to npm with provenance (skipping versions
   already published).
4. Move the `v1` tag to the new commit so the GitHub Action picks it up.

## Commit messages

Conventional Commits are appreciated (`feat:`, `fix:`, `docs:`, `chore:`) but not
strictly enforced. Keep them descriptive.

## Reporting security issues in Pentry itself

Please **don't** open a public issue for a vulnerability in Pentry. See
[SECURITY.md](./SECURITY.md) for private disclosure.

## Code of conduct

By participating you agree to abide by our
[Code of Conduct](./CODE_OF_CONDUCT.md).
