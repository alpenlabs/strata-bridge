#!/usr/bin/env python3
"""guest_publish.py — Helpers for the "Publish SP1 Bridge Guests" workflow.

Bundles the concerns that the workflow chains together so each workflow step
is one line. Pure-stdlib so it runs on every GitHub-hosted runner without an
install step.

Subcommands:
    validate    Verify workflow_dispatch inputs before any network/build work.
    fetch       Download the ASM guest (the selected network's, when the release
                ships one per network) and the Moho guest, check each file against
                the digest GitHub records for it, write asm-vk.json / moho-vk.json
                from the published predicates, and fetch asm-params.json (plus
                moho-genesis.json, when anchoring at an existing Moho state) into
                $OUTPUT_DIR.
                The workflow checks both predicates against the ELFs before building.
    summarize   Verify built artifacts, write the bridge manifest, and append a
                traceability block to $GITHUB_STEP_SUMMARY.
    upload      Copy the bridge guests (+vkeys) to
                s3://<bucket>/<prefix>/bridge/<version>/, each with a
                `<name>.sha256` sidecar in `sha256sum -c` format. Every object
                is written create-only: an existing key fails the run.

<version> is `<env>-<genesis>-<bridge_sha8>-<YYYYMMDDTHHMMSSZ>`, fixed once by
`summarize` and stored in manifest.json; the circuit job reads it from there.

Each subcommand reads its inputs from environment variables documented on the
per-command function. Shared helpers live in ci_common.py.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from ci_common import (
    fail,
    genesis_l1_height,
    manifest_version,
    publish_timestamp,
    publish_version,
    require_conditional_put,
    s3_put_new,
    set_outputs,
    sha256_hex,
    validate_env,
    write_sha256_sidecar,
)


# ---- validate --------------------------------------------------------------

# No `/` — git tags and `gh release download` accept it, but
# actions/upload-artifact rejects names containing `/`, and the artifact name
# embeds the tags directly. Reject here so the failure is fast, not after the
# ~90-minute guest build.
TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,200}$")
REF_RE = re.compile(r"^[A-Za-z0-9._/@:-]+$")
WHITESPACE_RE = re.compile(r"\s")
# github.com /blob/ URLs serve HTML, not raw JSON — reject early so the
# JSON-validation step doesn't fail later with a more confusing error.
BLOB_URL_RE = re.compile(r"^https://github\.com/[^/]+/[^/]+/blob/")


def validate_url(name: str, url: str) -> None:
    if WHITESPACE_RE.search(url):
        fail(f"{name} must not contain whitespace")
    if not url.startswith("https://"):
        fail(f"{name} must start with https://")
    if len(url) > 2048:
        fail(f"{name} exceeds 2048 chars")
    if BLOB_URL_RE.match(url):
        fail(
            f"{name} is a github.com /blob/ view URL (returns HTML). "
            "Use the raw URL: replace 'github.com' with 'raw.githubusercontent.com' "
            "and drop '/blob' (or click the 'Raw' button on GitHub)."
        )


def validate_spec_id(spec_id: str) -> int:
    # SpecId is a u16 in asm.
    if not spec_id.isdigit() or int(spec_id) > 0xFFFF:
        fail(f"asm_genesis_spec_id must be a u16, got {spec_id!r}")
    return int(spec_id)


ASM_NETWORKS = ("mainnet", "staging", "testnet")


def validate_asm_network(network: str) -> str:
    if network not in ASM_NETWORKS:
        fail(f"asm_network must be one of {', '.join(ASM_NETWORKS)}, got {network!r}")
    return network


def validate_genesis_source(asm_genesis_spec_id: str, moho_genesis_url: str) -> None:
    if bool(asm_genesis_spec_id) == bool(moho_genesis_url):
        fail(
            "set exactly one of asm_genesis_spec_id (anchor at ASM genesis) and "
            "moho_genesis_url (anchor at an existing Moho state)"
        )
    if asm_genesis_spec_id:
        validate_spec_id(asm_genesis_spec_id)
    else:
        validate_url("moho_genesis_url", moho_genesis_url)


def cmd_validate() -> None:
    """Env: INPUT_ENV, INPUT_ASM_TAG, INPUT_MOHO_TAG, INPUT_ASM_PARAMS_URL,
    INPUT_ASM_NETWORK, INPUT_REF (optional), and exactly one of
    INPUT_ASM_GENESIS_SPEC_ID and INPUT_MOHO_GENESIS_URL."""
    env = os.environ["INPUT_ENV"]
    asm_params_url = os.environ["INPUT_ASM_PARAMS_URL"]
    ref = os.environ.get("INPUT_REF", "")

    validate_env(env)
    validate_asm_network(os.environ["INPUT_ASM_NETWORK"])
    validate_genesis_source(
        os.environ.get("INPUT_ASM_GENESIS_SPEC_ID", ""),
        os.environ.get("INPUT_MOHO_GENESIS_URL", ""),
    )

    for name in ("asm_tag", "moho_tag"):
        tag = os.environ[f"INPUT_{name.upper()}"]
        if WHITESPACE_RE.search(tag):
            fail(f"{name} must not contain whitespace")
        if not TAG_RE.fullmatch(tag):
            fail(f"{name} contains unsupported characters (allowed: [A-Za-z0-9._-])")

    validate_url("asm_params_url", asm_params_url)

    if ref:
        if WHITESPACE_RE.search(ref):
            fail("ref must not contain whitespace")
        if not REF_RE.fullmatch(ref):
            fail("ref contains unsupported characters")

    # The create-only upload runs after the ~90-minute build; check the CLI now.
    require_conditional_put()


# ---- fetch -----------------------------------------------------------------

SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
GUESTS = ("asm", "moho")
# Release provenance of the guest ELFs, written by `fetch` into OUTPUT_DIR.
GUESTS_FILE = "guests.json"


def release_assets(repo: str, tag: str) -> dict[str, str | None]:
    """Map each asset of the release to the sha256 digest GitHub records for it."""
    result = subprocess.run(
        ["gh", "release", "view", tag, "--repo", repo, "--json", "assets"],
        check=True,
        capture_output=True,
        text=True,
    )
    return {a["name"]: a.get("digest") for a in json.loads(result.stdout)["assets"]}


def asset_stem(guest: str, assets: dict[str, str | None], network: str) -> str:
    """Name stem of the guest's assets: `<network>-asm` when the release ships one ASM
    guest per network, otherwise the guest name (Moho, and ASM releases before v0.6)."""
    if guest == "asm" and any(name.endswith("-asm.elf") for name in assets):
        return f"{validate_asm_network(network)}-asm"
    return guest


def fetch_release(
    guest: str, tag: str, output_dir: Path, *, network: str = ""
) -> dict[str, str]:
    """Download a guest and predicate via `gh` and return the release metadata.

    The asset names come from the release itself, so ASM releases with one guest per
    network and those with a single `asm.elf` both resolve. Each download is checked
    against the digest GitHub records for the asset; the workflow then checks both
    published predicates against their ELFs before building bridge guests.

    Assumes the repo is public. If this 404s on a tag known to exist, the repo is
    likely private: route a token with `Contents: read` on it via GH_TOKEN.
    """
    repo = f"alpenlabs/{guest}"
    assets = release_assets(repo, tag)
    stem = asset_stem(guest, assets, network)
    elf, predicate_file = f"{stem}.elf", f"{stem}-predicate.txt"
    missing = [name for name in (elf, predicate_file) if name not in assets]
    if missing:
        fail(f"{repo} {tag} has no {', '.join(missing)}; its assets: {sorted(assets)}")

    release_dir = output_dir / guest
    release_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "gh",
        "release",
        "download",
        tag,
        "--repo",
        repo,
        "--clobber",
        "--dir",
        str(release_dir),
    ]
    for name in (elf, predicate_file):
        cmd += ["--pattern", name]
    subprocess.run(cmd, check=True)

    for name in (elf, predicate_file):
        actual = f"sha256:{sha256_hex(release_dir / name)}"
        if assets[name] != actual:
            fail(f"{repo} {tag}: {name} is {actual}, the release records {assets[name]}")

    shutil.copyfile(release_dir / elf, output_dir / f"{guest}.elf")
    predicate = (release_dir / predicate_file).read_text().strip()
    # The genesis loader reads the vk file as a JSON string holding the predicate.
    (output_dir / f"{guest}-vk.json").write_text(json.dumps(predicate) + "\n")

    rev = resolve_rev(repo, tag)
    elf_sha256 = sha256_hex(release_dir / elf)
    print(f"{elf}: sha256 {elf_sha256} ({repo} {tag} @ {rev})")
    print(f"{guest} predicate: {predicate}")
    metadata = {
        "repo": repo,
        "tag": tag,
        "rev": rev,
        "asset": elf,
        "elf_sha256": elf_sha256,
    }
    # Only a release with one ASM guest per network has a network to record.
    if stem != guest:
        metadata["network"] = network
    return metadata


def resolve_rev(repo: str, tag: str) -> str:
    """Resolve a tag to its full commit SHA via the GitHub API.

    The commits endpoint dereferences both lightweight and annotated tags, so it
    returns the underlying commit regardless of tag kind.
    """
    result = subprocess.run(
        ["gh", "api", f"repos/{repo}/commits/{tag}", "--jq", ".sha"],
        check=True,
        capture_output=True,
        text=True,
    )
    sha = result.stdout.strip()
    if not SHA1_RE.fullmatch(sha):
        fail(f"could not resolve {repo} tag {tag} to a commit sha (got {sha!r})")
    return sha


MOHO_GENESIS_FILE = "moho-genesis.json"
HEX_RE = re.compile(r"^(0x)?([0-9a-fA-F]{2})+$")
BLKID_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MOHO_STATE_FIELDS = {"inner_state", "next_predicate", "export_state"}


def fetch_json(url: str, output_path: Path) -> object:
    """Download `url` to `output_path`, failing unless it is JSON; return the parsed value.

    A github.com /blob/ URL would 200 OK with HTML; the JSON decode below catches
    that and fails with a clear error rather than letting build.rs panic on it.
    """
    name = output_path.name
    # Defense in depth — `validate` already enforces https://, but re-check here
    # so this subcommand is safe to run outside the workflow too.
    if urlparse(url).scheme != "https":
        fail(f"{name} URL must be https")

    req = urllib.request.Request(url, headers={"User-Agent": "strata-bridge-ci/1"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = resp.read()
    if not body:
        fail(f"{name} from {url} is empty")
    try:
        value = json.loads(body)
    except json.JSONDecodeError as e:
        fail(
            f"{name} is not valid JSON ({e}); a github.com /blob/ URL "
            "returns HTML — use the raw URL instead"
        )
    output_path.write_bytes(body)
    return value


def check_moho_genesis(moho_genesis: object) -> dict:
    """Shape-check moho-genesis.json before the ~90-minute build; build.rs decodes it."""
    if not isinstance(moho_genesis, dict) or set(moho_genesis) != {"block", "moho_state"}:
        fail(f"{MOHO_GENESIS_FILE} must be an object with exactly `block` and `moho_state`")
    block = moho_genesis["block"]
    if not (
        isinstance(block, dict)
        and set(block) == {"height", "blkid"}
        and type(block["height"]) is int  # not bool
        and 0 <= block["height"] <= 0xFFFFFFFF
        and isinstance(block["blkid"], str)
        and BLKID_RE.fullmatch(block["blkid"])
    ):
        fail(
            f"{MOHO_GENESIS_FILE} `block` must be "
            '{"height": <u32>, "blkid": <64 hex chars>}'
        )
    moho_state = moho_genesis["moho_state"]
    if isinstance(moho_state, dict):
        if set(moho_state) != MOHO_STATE_FIELDS:
            fail(
                f"{MOHO_GENESIS_FILE} `moho_state` object must have exactly "
                f"{', '.join(sorted(MOHO_STATE_FIELDS))}, as getMohoState returns it"
            )
    elif not isinstance(moho_state, str) or not HEX_RE.fullmatch(moho_state.strip()):
        fail(
            f"{MOHO_GENESIS_FILE} `moho_state` must be the getMohoState object "
            "or the hex of its SSZ bytes"
        )
    return block


def cmd_fetch() -> None:
    """Env: ASM_TAG, ASM_NETWORK, MOHO_TAG, ASM_PARAMS_URL, OUTPUT_DIR, GH_TOKEN,
    MOHO_GENESIS_URL (optional)."""
    network = validate_asm_network(os.environ["ASM_NETWORK"])
    asm_params_url = os.environ["ASM_PARAMS_URL"]
    moho_genesis_url = os.environ.get("MOHO_GENESIS_URL", "")
    output_dir = Path(os.environ["OUTPUT_DIR"])
    # `gh` reads GH_TOKEN itself; we only verify it's present so a missing token
    # fails fast with a clear error instead of an interactive gh auth prompt.
    if not os.environ.get("GH_TOKEN"):
        fail("GH_TOKEN must be set")

    output_dir.mkdir(parents=True, exist_ok=True)
    guests = {
        g: fetch_release(g, os.environ[f"{g.upper()}_TAG"], output_dir, network=network)
        for g in GUESTS
    }
    (output_dir / GUESTS_FILE).write_text(json.dumps(guests, indent=2) + "\n")
    fetch_json(asm_params_url, output_dir / "asm-params.json")
    if moho_genesis_url:
        block = check_moho_genesis(
            fetch_json(moho_genesis_url, output_dir / MOHO_GENESIS_FILE)
        )
        print(f"anchoring at existing Moho state, block {block['height']} {block['blkid']}")


# ---- summarize -------------------------------------------------------------

EXPECTED_ARTIFACTS = (
    "bridge-proof.elf",
    "bridge-proof.predicate",
    "bridge-proof-vkey.bin",
    "counterproof.elf",
    "counterproof.predicate",
    "counterproof-vkey.bin",
)

# Copied verbatim into the artifact so the bundle is self-describing after GHA retention evicts the run page.
BUNDLED_INPUTS = ("asm-params.json", "asm-vk.json", "moho-vk.json")


def cmd_summarize() -> None:
    """Env: ELF_DIR, INPUTS_DIR, DEPLOY_ENV, ASM_PARAMS_URL, BRIDGE_REF, BRIDGE_SHA,
    GITHUB_STEP_SUMMARY, and exactly one of ASM_GENESIS_SPEC_ID and MOHO_GENESIS_URL."""
    elf_dir = Path(os.environ["ELF_DIR"])
    inputs_dir = Path(os.environ["INPUTS_DIR"])
    # DEPLOY_ENV, not ENV: POSIX reserves `ENV` as a shell startup-file path, so keep
    # it out of the environment of steps that shell out.
    env = validate_env(os.environ["DEPLOY_ENV"])
    asm_params_url = os.environ["ASM_PARAMS_URL"]
    spec_id_input = os.environ.get("ASM_GENESIS_SPEC_ID", "")
    moho_genesis_url = os.environ.get("MOHO_GENESIS_URL", "")
    validate_genesis_source(spec_id_input, moho_genesis_url)
    # Caller resolves these from `inputs.ref || github.ref` + `git rev-parse HEAD`
    # post-checkout. We can't fall back to GITHUB_REF/GITHUB_SHA because those
    # always describe the dispatch event, not the (possibly overridden) build ref.
    bridge_ref = os.environ["BRIDGE_REF"]
    bridge_sha = os.environ["BRIDGE_SHA"]
    summary_path = Path(os.environ["GITHUB_STEP_SUMMARY"])

    for name in EXPECTED_ARTIFACTS:
        p = elf_dir / name
        if not p.is_file() or p.stat().st_size == 0:
            fail(f"expected artifact missing or empty: {p}")

    bridge_predicate = (elf_dir / "bridge-proof.predicate").read_text().strip()
    counter_predicate = (elf_dir / "counterproof.predicate").read_text().strip()
    # The `-vkey.bin` files are the raw 32-byte SP1 program vkey hashes. Log them
    # as hex so consumers can grab the vkey without parsing the predicate blob.
    bridge_vkey_hex = (elf_dir / "bridge-proof-vkey.bin").read_bytes().hex()
    counter_vkey_hex = (elf_dir / "counterproof-vkey.bin").read_bytes().hex()
    digests = {name: sha256_hex(elf_dir / name) for name in EXPECTED_ARTIFACTS}

    asm_params = json.loads((inputs_dir / "asm-params.json").read_text())
    genesis = genesis_l1_height(asm_params)
    published_at = publish_timestamp()
    version = publish_version(env, genesis, bridge_sha[:8], published_at)
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    guests = json.loads((inputs_dir / GUESTS_FILE).read_text())

    if moho_genesis_url:
        block = check_moho_genesis(json.loads((inputs_dir / MOHO_GENESIS_FILE).read_text()))
        genesis_source = {
            "kind": "moho_state",
            "moho_genesis_url": moho_genesis_url,
            "block": block,
        }
        bundled_inputs = (*BUNDLED_INPUTS, MOHO_GENESIS_FILE)
        genesis_line = (
            f"existing Moho state at block `{block['height']}` `{block['blkid']}` "
            f"from `{moho_genesis_url}`"
        )
    else:
        spec_id = validate_spec_id(spec_id_input)
        genesis_source = {"kind": "asm_params", "asm_genesis_spec_id": spec_id}
        bundled_inputs = BUNDLED_INPUTS
        genesis_line = f"ASM genesis, spec `{spec_id}`"

    # Copy the exact input bytes alongside the ELFs so the bundle is
    # self-describing — a consumer can rebuild from these to verify.
    for name in bundled_inputs:
        src = inputs_dir / name
        if not src.is_file():
            fail(f"expected input missing: {src}")
        shutil.copyfile(src, elf_dir / name)
    input_digests = {name: sha256_hex(elf_dir / name) for name in bundled_inputs}

    manifest = {
        "schema": 6,
        "env": env,
        "version": version,
        "published_at": published_at,
        "guests": guests,
        "asm_params_url": asm_params_url,
        "asm_genesis_l1_height": genesis,
        "genesis_source": genesis_source,
        "run_id": run_id,
        "strata_bridge": {"ref": bridge_ref, "sha": bridge_sha},
        "predicates": {
            "bridge_proof": bridge_predicate,
            "counterproof": counter_predicate,
        },
        "vkeys": {
            "bridge_proof": bridge_vkey_hex,
            "counterproof": counter_vkey_hex,
        },
        "sha256": {**digests, **input_digests},
    }
    (elf_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )

    lines: list[str] = [
        "## SP1 bridge guest publish",
        "",
        f"- env: `{env}`",
        f"- version: `{version}`",
        *(
            f"- {name}.elf: `{g['elf_sha256']}` (`{g['asset']}` from {g['repo']} `{g['tag']}` @ `{g['rev']}`)"
            for name, g in guests.items()
        ),
        f"- asm network: `{guests['asm'].get('network', 'none (single guest for every network)')}`",
        f"- asm-params source: `{asm_params_url}`",
        f"- bridge genesis: {genesis_line}",
        f"- strata-bridge ref: `{bridge_ref}` @ `{bridge_sha}`",
        "",
        "Artifact also contains `manifest.json` plus the verbatim input JSONs"
        f" ({', '.join(f'`{n}`' for n in bundled_inputs)}) so the bundle is"
        " self-describing once the run page expires.",
        "",
        "### Predicates",
        "",
        f"- bridge-proof: `{bridge_predicate}`",
        f"- counterproof: `{counter_predicate}`",
        "",
        "### Verifying keys (vkey hash, hex)",
        "",
        f"- bridge-proof: `{bridge_vkey_hex}`",
        f"- counterproof: `{counter_vkey_hex}`",
        "",
        "### SHA-256",
        "",
        "```",
        *(f"{digest}  {name}" for name, digest in digests.items()),
        *(f"{digest}  {name}" for name, digest in input_digests.items()),
        "```",
        "",
    ]

    with summary_path.open("a", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ---- upload ----------------------------------------------------------------

# manifest.json goes last: its presence marks a tree that finished uploading.
BRIDGE_UPLOAD_FILES = (
    "bridge-proof.elf",
    "counterproof.elf",
    "bridge-proof-vkey.bin",
    "counterproof-vkey.bin",
    "manifest.json",
)

# A manifest needs no sidecar: it already carries the digest of every file beside it.
NO_SIDECAR = frozenset({"manifest.json"})


def upload_tree(
    names: tuple[str, ...], src_dir: Path, base: str, digests: dict[str, str]
) -> list[str]:
    """Create each of `names` from `src_dir` at `<base>/<name>`, following every
    non-manifest object with its `<name>.sha256` sidecar.

    Digests come from the manifest `summarize` already wrote, so a sidecar can
    never disagree with the manifest beside it.
    """
    # Resolve every digest up front: a missing one means summarize and upload
    # disagree about what was built, and failing mid-loop would half-publish the tree.
    missing = [n for n in names if n not in NO_SIDECAR and not digests.get(n)]
    if missing:
        fail(f"manifest has no sha256 for {', '.join(missing)}; cannot write sidecars")

    uris: list[str] = []
    for name in names:
        dst = f"{base}/{name}"
        s3_put_new(src_dir / name, dst)
        uris.append(dst)
        if name in NO_SIDECAR:
            continue
        sidecar = write_sha256_sidecar(digests[name], name, src_dir)
        s3_put_new(sidecar, f"{dst}.sha256")
        uris.append(f"{dst}.sha256")
    return uris


def cmd_upload() -> None:
    """Env: ELF_DIR, S3_BUCKET, S3_PREFIX (default elfs), GITHUB_OUTPUT,
    GITHUB_STEP_SUMMARY.

    Uploads <prefix>/bridge/<version>/ (built guests + vkeys + manifest), each
    ELF/vkey followed by its `<name>.sha256` sidecar. The asm and moho ELFs are
    not republished; their releases are the source of truth.
    """
    elf_dir = Path(os.environ["ELF_DIR"])
    bucket = os.environ["S3_BUCKET"]
    prefix = os.environ.get("S3_PREFIX", "elfs")

    manifest = json.loads((elf_dir / "manifest.json").read_text())
    bridge_version = manifest_version(manifest)
    bridge_key_prefix = f"{prefix}/bridge/{bridge_version}"
    bridge_base = f"s3://{bucket}/{bridge_key_prefix}"

    uris = upload_tree(
        BRIDGE_UPLOAD_FILES, elf_dir, bridge_base, manifest.get("sha256") or {}
    )

    set_outputs(
        bridge_version=bridge_version,
        bridge_s3_base=bridge_base,
    )

    summary_path = Path(os.environ["GITHUB_STEP_SUMMARY"])
    lines = [
        "### S3 upload",
        "",
        f"- bridge: `{bridge_base}/`",
        "",
        *(f"- `{uri}`" for uri in uris),
        "",
        "### Deployment pins",
        "",
        "```yaml",
        f"bucket: {bucket}",
        f"prefix: {bridge_key_prefix}",
        "```",
        "",
    ]
    with summary_path.open("a", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ---- entry point -----------------------------------------------------------

COMMANDS = {
    "validate": cmd_validate,
    "fetch": cmd_fetch,
    "summarize": cmd_summarize,
    "upload": cmd_upload,
}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Helpers for the Publish SP1 Bridge Guests workflow.",
    )
    parser.add_argument(
        "command",
        choices=sorted(COMMANDS),
        help="Which step to run; inputs come from env vars (see module docstring).",
    )
    args = parser.parse_args()
    COMMANDS[args.command]()


if __name__ == "__main__":
    main()
