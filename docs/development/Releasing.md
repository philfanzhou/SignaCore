# Releasing SignaCore

A release tag runs the CI workflow, publishes the container image to GHCR, and creates the
GitHub Release with the image digest. The workflow uses its short-lived `GITHUB_TOKEN` for
publishing.

## Cut a release

1. Confirm the commit you want to release is on `main`. Check its ancestry before creating
   the tag. The workflow validates the tag format.
2. Tag it and push the tag:

   ```bash
   git tag v1.2.0 <commit-on-main>     # or v1.2.0-rc.1 for a release candidate
   git push origin v1.2.0
   ```

3. Watch the **CI** workflow and verify that the GitHub Release records the published image digest.

A push to `main` runs the verification jobs. Publishing runs on release tags. The browser and
Consul acceptance jobs are prerequisites of `Build & Test`, so the existing aggregate check blocks
merges when either real-environment verification fails; branch-protection settings remain managed
outside the repository.

## Version rules

- Release tags match `vMAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH-rc.NUMBER`. The GitHub Release
  takes its title from the Git tag. The image takes the version without the `v` prefix.
- Stable tags also move the stable minor channel and `latest`.
- `rc` tags publish a prerelease image and a prerelease on GitHub. The stable channels move on
  stable releases.

## What must pass before publishing

| Job | Verification |
| --- | --- |
| `build-test` | Static checks, unit tests, integration shards, real browser acceptance, real Consul acceptance, container image scanning and smoke tests, and identity-based cross-task skipped-test coverage all pass. |
| `database-contracts` | The PostgreSQL/SQLite contract matrix passes with matching artifact provenance. |
| `consul-acceptance` | The real Consul agent acceptance cases pass with matching artifact provenance. |
| `publish-container` | Waits for `build-test`, `database-contracts` and `consul-acceptance`; builds the image for AMD64 and ARM64, publishes it to GHCR, and records its digest. |

The publish job reads and writes a shared BuildKit cache at
`ghcr.io/philfanzhou/signacore:buildcache`. An Actions cache is scoped to one ref, so a release
tag could not restore what the previous tag exported.

If image publishing succeeds and GitHub Release creation fails, rerun the workflow for the same
tag to finish creating the release. An existing GitHub Release keeps its notes on a rerun. To
correct a release, publish a new version.
