#!/usr/bin/env bash
# find_published_image.sh: Look an image tag up in the registries before building it.
#
# Image tags are commit SHAs and are written once. A rebuild of the same commit is
# not byte-identical, so a run that finds the tag in either registry must reuse that
# image instead of building a second one.
#
# Any lookup error other than "not found" fails the job.
#
# Expected env vars:
#   AWS_REGION, ECR_REGISTRY, ECR_REPOSITORY_PREFIX: private registry
#   REPOSITORY          private repository name, without the prefix
#   IMAGE_TAG           tag to look up
#   PUBLIC_REPOSITORY   public repository name; empty for private-only images
#   PUBLIC_ECR_REGISTRY, PUBLIC_ECR_NAMESPACE: needed with PUBLIC_REPOSITORY
#   GITHUB_OUTPUT       path to the GHA outputs file (set by the runner)
#
# Outputs:
#   private_exists, public_exists: "true" or "false"
#   source: published image to reuse (private preferred), empty if there is none

set -euo pipefail

private_ref="${ECR_REGISTRY}/${ECR_REPOSITORY_PREFIX}/${REPOSITORY}:${IMAGE_TAG}"
public_ref=""
private_exists=false
public_exists=false

# batch-get-image is part of the pull permissions the role already has.
result="$(aws ecr batch-get-image \
  --region "${AWS_REGION}" \
  --registry-id "${ECR_REGISTRY%%.*}" \
  --repository-name "${ECR_REPOSITORY_PREFIX}/${REPOSITORY}" \
  --image-ids "imageTag=${IMAGE_TAG}" \
  --query '[length(images), failures[0].failureCode]' \
  --output text)"
read -r image_count failure_code <<< "${result}"
if [[ "${image_count}" == "1" ]]; then
  private_exists=true
elif [[ "${failure_code}" != "ImageNotFound" ]]; then
  echo "::error::could not check whether ${private_ref} exists (${failure_code})"
  exit 1
fi

# The anonymous registry API needs no AWS permissions.
if [[ -n "${PUBLIC_REPOSITORY:-}" ]]; then
  repo="${PUBLIC_ECR_NAMESPACE}/${PUBLIC_REPOSITORY}"
  public_ref="${PUBLIC_ECR_REGISTRY}/${repo}:${IMAGE_TAG}"
  token="$(curl -fsS --retry 3 \
    "https://${PUBLIC_ECR_REGISTRY}/token/?scope=repository:${repo}:pull" \
    | jq -r '.token // empty')"
  if [[ -z "${token}" ]]; then
    echo "::error::could not get an anonymous pull token for ${repo}"
    exit 1
  fi
  status="$(curl -sS --retry 3 -o /dev/null -w '%{http_code}' --head \
    -H "Authorization: Bearer ${token}" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json' \
    "https://${PUBLIC_ECR_REGISTRY}/v2/${repo}/manifests/${IMAGE_TAG}")"
  case "${status}" in
    200) public_exists=true ;;
    404) ;;
    *)
      echo "::error::could not check whether ${public_ref} exists (HTTP ${status})"
      exit 1
      ;;
  esac
fi

source_ref=""
if [[ "${private_exists}" == "true" ]]; then
  source_ref="${private_ref}"
elif [[ "${public_exists}" == "true" ]]; then
  source_ref="${public_ref}"
fi

if [[ -n "${source_ref}" ]]; then
  echo "::notice::reusing published image ${source_ref} instead of rebuilding it"
else
  echo "${REPOSITORY}:${IMAGE_TAG} is not published yet"
fi

{
  echo "private_exists=${private_exists}"
  echo "public_exists=${public_exists}"
  echo "source=${source_ref}"
} >> "${GITHUB_OUTPUT}"
