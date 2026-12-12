# Opt-in SP1 proving mode: build the guest ELF and enable the `sp1` feature on the bridge
# node. The mock-vs-real choice is driven entirely by SP1_PROVER, which every operator's
# bridge node inherits from this exported env:
#   - unset / "mock": fast mock proofs (default; no real proving)
#   - "cpu" / "cuda" / "network": real SP1 proving (much slower)
#
# With external bitcoin, generate asm-params from the live L1 (mining to genesis height)
# and bake them into the ELF so proofs verify against the actual chain; otherwise build
# with bundled stub params.
#
# Sourced from run_test.sh after `pushd ..`: expects CWD = repo root and consumes `$ASM_REF`.

# Downloads <guest>.elf from the alpenlabs/<guest> release <tag> into $GUEST_ELFS_DIR, checks
# it against the release's SHA256SUMS, logs its sha256, and prints its path.
fetch_release_elf() {
    local guest="$1" ref_type="$2" tag="$3"
    if [ "$ref_type" != "tag" ]; then
        echo "ERROR: $guest is pinned by $ref_type $tag; release ELFs need a tag pin" >&2
        return 1
    fi
    local dir="$GUEST_ELFS_DIR/$guest-$tag"
    local url="https://github.com/alpenlabs/$guest/releases/download/$tag"
    mkdir -p "$dir"
    for file in "$guest.elf" SHA256SUMS; do
        curl -fsSL --proto "=https" --retry 5 --retry-delay 5 --retry-all-errors \
            -o "$dir/$file" "$url/$file" || return 1
    done
    # Command substitution drops `set -e`, so each failure has to return explicitly.
    # Match both sha256sum line forms: `<digest>  <name>` (text) and `<digest> *<name>` (binary).
    ( cd "$dir" && grep -E " [ *]$guest\.elf\$" SHA256SUMS | shasum -a 256 -c - ) >&2 || return 1
    echo "$guest.elf ($tag) sha256: $(shasum -a 256 "$dir/$guest.elf" | cut -d' ' -f1)" >&2
    echo "$dir/$guest.elf"
}

# asm publishes one guest per network, each baking in that network's runtime params, and no
# SHA256SUMS. The fn-test params carry no runtime section, like testnet's, so the testnet guest
# is the one that matches. Downloads it with its predicate into $GUEST_ELFS_DIR and prints the
# ELF path; the caller checks the predicate it derives against `<elf dir>/asm-predicate.txt`.
ASM_RELEASE_NETWORK=testnet
fetch_asm_release_elf() {
    local ref_type="$1" tag="$2"
    if [ "$ref_type" != "tag" ]; then
        echo "ERROR: asm is pinned by $ref_type $tag; release ELFs need a tag pin" >&2
        return 1
    fi
    local dir="$GUEST_ELFS_DIR/asm-$tag"
    local url="https://github.com/alpenlabs/asm/releases/download/$tag"
    mkdir -p "$dir"
    curl -fsSL --proto "=https" --retry 5 --retry-delay 5 --retry-all-errors \
        -o "$dir/asm.elf" "$url/$ASM_RELEASE_NETWORK-asm.elf" || return 1
    curl -fsSL --proto "=https" --retry 5 --retry-delay 5 --retry-all-errors \
        -o "$dir/asm-predicate.txt" "$url/$ASM_RELEASE_NETWORK-asm-predicate.txt" || return 1
    echo "$ASM_RELEASE_NETWORK-asm.elf ($tag) sha256: $(shasum -a 256 "$dir/asm.elf" | cut -d' ' -f1)" >&2
    echo "$dir/asm.elf"
}

BRIDGE_FEATURES=""
if [ "$BRIDGE_PROOF_SP1" = "1" ]; then
    export SP1_PROVER="${SP1_PROVER:-mock}"
    # The guests bake the Moho genesis in, so they must match the asm-runner's genesis spec
    # (`ASM_SPEC_ID` in constants.py).
    export BRIDGE_PROOF_ASM_GENESIS_SPEC_ID=2
    if [ "$BRIDGE_EXTERNAL_BITCOIN" = "1" ]; then
        export BRIDGE_PROOF_ASM_PARAMS_DIR="$(realpath functional-tests)/_asm_params"
        mkdir -p "$BRIDGE_PROOF_ASM_PARAMS_DIR"
        export BRIDGE_PROOF_NUM_OPERATORS="${BRIDGE_PROOF_NUM_OPERATORS:-2}"

        # Opt-in: real SP1 ASM+Moho proving. Fetch the asm/moho guest ELFs from the
        # releases of the pinned asm/moho tags, derive their SP1 predicates, and (later)
        # point the asm-runner at the ELFs. Without this, the asm-runner signs native Schnorr
        # attestations and the vk files stay Bip340Schnorr.
        if [ "$BRIDGE_PROOF_SP1_ASM" = "1" ]; then
            read -r MOHO_REF_TYPE MOHO_REF < <(extract_cargo_git_ref moho-types)
            GUEST_ELFS_DIR="$(realpath functional-tests)/.guest-elfs"
            # BRIDGE_PROOF_LOCAL_{ASM,MOHO}_ELF point at locally built guests (both or
            # neither), used in place of the release ELFs.
            if [ "${BRIDGE_PROOF_LOCAL_ASM_ELF:+1}" != "${BRIDGE_PROOF_LOCAL_MOHO_ELF:+1}" ]; then
                echo "ERROR: set both BRIDGE_PROOF_LOCAL_ASM_ELF and BRIDGE_PROOF_LOCAL_MOHO_ELF, or neither" >&2
                exit 1
            fi
            if [ "${BRIDGE_PROOF_SP1_COMPRESSED_MOHO:-0}" = "1" ] && [ -z "${BRIDGE_PROOF_LOCAL_ASM_ELF:-}" ]; then
                echo "ERROR: BRIDGE_PROOF_SP1_COMPRESSED_MOHO=1 requires BRIDGE_PROOF_LOCAL_{ASM,MOHO}_ELF (the release guests prove Groth16)" >&2
                exit 1
            fi
            if [ -n "${BRIDGE_PROOF_LOCAL_ASM_ELF:-}" ]; then
                BRIDGE_PROOF_ASM_ELF_PATH="$(realpath "$BRIDGE_PROOF_LOCAL_ASM_ELF")"
                BRIDGE_PROOF_MOHO_ELF_PATH="$(realpath "$BRIDGE_PROOF_LOCAL_MOHO_ELF")"
            else
                BRIDGE_PROOF_ASM_ELF_PATH="$(fetch_asm_release_elf "$ASM_REF_TYPE" "$ASM_REF")"
                BRIDGE_PROOF_MOHO_ELF_PATH="$(fetch_release_elf moho "$MOHO_REF_TYPE" "$MOHO_REF")"
            fi
            export BRIDGE_PROOF_ASM_ELF_PATH BRIDGE_PROOF_MOHO_ELF_PATH

            # Derive the predicates the bridge proof verifies against. These match the
            # asm-runner's own, which it derives from the same ELFs. With
            # BRIDGE_PROOF_SP1_COMPRESSED_MOHO=1 the ASM and Moho guests prove compressed
            # (STARK) proofs and the bridge guests verify the Moho proof as a deferred proof.
            PREDICATE_ARGS=""
            unset BRIDGE_PROOF_DEFERRED_MOHO_ELF
            if [ "${BRIDGE_PROOF_SP1_COMPRESSED_MOHO:-0}" = "1" ]; then
                PREDICATE_ARGS="--compressed"
                export BRIDGE_PROOF_DEFERRED_MOHO_ELF="$BRIDGE_PROOF_MOHO_ELF_PATH"
            fi
            cargo build --release -p proof-datatool --features sp1
            # Assign before exporting so a failed derivation trips `set -e`.
            BRIDGE_PROOF_SP1_ASM_PREDICATE="$(target/release/proof-datatool sp1-predicate $PREDICATE_ARGS "$BRIDGE_PROOF_ASM_ELF_PATH")"
            BRIDGE_PROOF_SP1_MOHO_PREDICATE="$(target/release/proof-datatool sp1-predicate $PREDICATE_ARGS "$BRIDGE_PROOF_MOHO_ELF_PATH")"
            export BRIDGE_PROOF_SP1_ASM_PREDICATE BRIDGE_PROOF_SP1_MOHO_PREDICATE
            # A release ships the predicate of its asm.elf; locally built guests have none.
            if [ -z "${BRIDGE_PROOF_LOCAL_ASM_ELF:-}" ]; then
                ASM_RELEASE_PREDICATE="$(tr -d '[:space:]' < "$(dirname "$BRIDGE_PROOF_ASM_ELF_PATH")/asm-predicate.txt")"
                if [ "$BRIDGE_PROOF_SP1_ASM_PREDICATE" != "$ASM_RELEASE_PREDICATE" ]; then
                    echo "ERROR: asm.elf predicate does not match the release's $ASM_RELEASE_NETWORK-asm-predicate.txt" >&2
                    exit 1
                fi
            fi
            echo "ASM predicate:  $BRIDGE_PROOF_SP1_ASM_PREDICATE"
            echo "MOHO predicate: $BRIDGE_PROOF_SP1_MOHO_PREDICATE"
        fi

        # Also pre-funds operator general wallets so ASM genesis anchors at the
        # post-funded tip.
        echo "SP1 proving mode (SP1_PROVER=$SP1_PROVER): pre-funding operators and generating asm-params from external L1 $BITCOIN_RPC_URL"
        ( cd functional-tests && uv run python gen_asm_params_external.py )
        export BRIDGE_PROOF_ASM_PARAMS_PATH="$BRIDGE_PROOF_ASM_PARAMS_DIR/asm-params.json"
        export BRIDGE_PROOF_ASM_VK_PATH="$BRIDGE_PROOF_ASM_PARAMS_DIR/asm-vk.json"
        export BRIDGE_PROOF_MOHO_VK_PATH="$BRIDGE_PROOF_ASM_PARAMS_DIR/moho-vk.json"

        # Opt-in second, deliberately STALE guest ELF pair, built from the bundled stub
        # params. Its genesis (asm anchor + asm/moho vks, and therefore the counterproof's
        # baked bridge_proof_vk) differs from the real-params build, so both vkeys — and
        # both Sp1Groth16 predicates — differ. A watchtower given the stale counterproof
        # ELF can prove `CounterproofMode::InvalidBridgeProof` against a bridge proof that
        # is in fact valid, which is how tests/full_mosaic forges an invalid counterproof.
        # Built BEFORE the real build so `elfs/` ends up holding the canonical artifacts
        # that every other test depends on.
        if [ "$BRIDGE_PROOF_SP1_STALE_ARTIFACTS" = "1" ]; then
            echo "building STALE SP1 guest ELFs from stub params (one extra guest build)"
            SKIP_PARAMS=1 cargo build --release -p strata-bridge-sp1-guest-builder --features build-elf
            STALE_ELF_DIR="$(realpath functional-tests)/_stale_elfs"
            mkdir -p "$STALE_ELF_DIR"
            cp guest-builder/sp1/elfs/{bridge-proof,counterproof}.{elf,predicate} "$STALE_ELF_DIR/"
            export BRIDGE_STALE_PROOF_SP1_ELF="$STALE_ELF_DIR/bridge-proof.elf"
            export BRIDGE_STALE_COUNTERPROOF_SP1_ELF="$STALE_ELF_DIR/counterproof.elf"
        fi

        cargo build --release -p strata-bridge-sp1-guest-builder --features build-elf

        # A "stale" predicate identical to the canonical one would make the invalid-
        # counterproof test pass vacuously. Fail the run instead of testing nothing.
        if [ "$BRIDGE_PROOF_SP1_STALE_ARTIFACTS" = "1" ]; then
            for name in bridge-proof counterproof; do
                if cmp -s "$STALE_ELF_DIR/$name.predicate" "guest-builder/sp1/elfs/$name.predicate"; then
                    echo "ERROR: stale and canonical $name predicates are identical; the stub-params build did not diverge" >&2
                    exit 1
                fi
            done
            echo "STALE predicate (bridge-proof):  $(cat "$STALE_ELF_DIR/bridge-proof.predicate")"
            echo "STALE predicate (counterproof): $(cat "$STALE_ELF_DIR/counterproof.predicate")"
        fi
    else
        echo "SP1 proving mode (SP1_PROVER=$SP1_PROVER): building guest ELF with stub params (may take several minutes)"
        SKIP_PARAMS=1 cargo build --release -p strata-bridge-sp1-guest-builder --features build-elf
    fi
    BRIDGE_FEATURES="--features sp1"
    export BRIDGE_PROOF_SP1_ELF="$(realpath guest-builder/sp1/elfs/bridge-proof.elf)"
    export BRIDGE_COUNTERPROOF_SP1_ELF="$(realpath guest-builder/sp1/elfs/counterproof.elf)"
    echo "SP1 ELF (bridge-proof):  $BRIDGE_PROOF_SP1_ELF (SP1_PROVER=$SP1_PROVER)"
    echo "SP1 ELF (counterproof): $BRIDGE_COUNTERPROOF_SP1_ELF"
fi
