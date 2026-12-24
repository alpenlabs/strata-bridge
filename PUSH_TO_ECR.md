# Push to ECR

This repository publishes bridge images through `.github/workflows/docker-publish-ecr.yml`.
Builds trigger automatically on `v*` tag pushes and can also be dispatched manually via `workflow_dispatch` from `main` or a `v*` tag (using **Use workflow from** in the Actions UI or `gh workflow run docker-publish-ecr.yml --ref <main|vX.Y.Z>`).

## Prerequisites

- Variables on the `AWS` GitHub environment:
  - `AWS_REGION`
  - `ECR_REGISTRY`
  - `ECR_REPOSITORY_PREFIX`
  - `AWS_ROLE_TO_ASSUME`
  - `PUBLIC_AWS_ROLE_TO_ASSUME`
- Access to run the `Docker Publish to ECR` workflow in GitHub Actions.

## Workflow Inputs

- `components`
  - Optional comma-separated list of images to build.
  - Allowed values: `base`, `rt`, `strata-bridge`, `strata-asm-runner`, `secret-service`, `all`.
  - The default is `all`.
- `dependency_tag`
  - Required only when building final app images without rebuilding `base` and `rt`.
  - This must be an existing tag already published for both dependency images.

## Build Flow

1. The workflow resolves the checkout ref, commit SHA, image tag, and build matrices.
2. Dependency images `bridge-base` and `bridge-rt` are built with `docker buildx` and pushed to private ECR.
3. App images pull those dependency images back into the runner, build locally, run Trivy, then push to private and public ECR.
4. The final report job downloads all Trivy artifacts and writes a rollup summary.

## Re-running a Publish

Image tags are commit SHAs and are written once. If an image is already published for the commit, the run reuses it instead of rebuilding, scans it again, and copies it to whichever registry is missing it. If both registries already have it, nothing is pushed. This makes it safe to re-run a failed publish, or to push a `v*` tag on a commit that was already published from `main`.

## Component Rules

- `base` and `rt` are treated as a pair whenever app images are rebuilt alongside dependency images.
- If you build only app images, you must supply `dependency_tag` so the workflow can pull the matching dependency images.
- Trivy scans are advisory. Scan failures emit warnings and still upload artifacts and SARIF when available.

## Common Runs

Build everything from `main` or a `v*` tag (selected via **Use workflow from** or `--ref`):

- `components=all`

Rebuild only the final app images against an existing dependency tag:

- `components=strata-bridge,strata-asm-runner,secret-service`
- `dependency_tag=<existing-tag>`

Rebuild dependency images together with one app image:

- `components=base,rt,strata-bridge`

## Outputs

- Private images are published to `${ECR_REGISTRY}/${ECR_REPOSITORY_PREFIX}/...`.
- App images are also published to `public.ecr.aws/${PUBLIC_ECR_NAMESPACE}/...`.
- Trivy JSON, SARIF, and Markdown summaries are uploaded as GitHub Actions artifacts.
