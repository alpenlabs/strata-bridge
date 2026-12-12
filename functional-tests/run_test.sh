#!/bin/bash
set -e
cd $(dirname $(realpath $0))
source env.bash

# Opt-in SP1 proving + external bitcoin config (see sp1-env.bash.sample).
# Present only when the user has set it up; absence = default runs.
if [ -f sp1-env.bash ]; then
    source sp1-env.bash
fi

# Mosaic circuit mode: mock (default; bundled 768 KB toy circuit) or full
# (generate the real g16 Groth16 circuit for this run — see g16-setup.bash).
export MOSAIC_CIRCUIT_MODE="${MOSAIC_CIRCUIT_MODE:-mock}"
case "$MOSAIC_CIRCUIT_MODE" in
    mock|full) ;;
    *)
        echo "ERROR: MOSAIC_CIRCUIT_MODE must be 'mock' or 'full' (got '$MOSAIC_CIRCUIT_MODE')" >&2
        exit 1
        ;;
esac

# Cut-and-choose parameters (N_CIRCUITS/N_OPEN_CIRCUITS): reduced = 5/3, full = 181/174.
# Independent of MOSAIC_CIRCUIT_MODE; disk cost is in README.md, "Full mosaic circuit mode".
export MOSAIC_CUT_AND_CHOOSE="${MOSAIC_CUT_AND_CHOOSE:-reduced}"
case "$MOSAIC_CUT_AND_CHOOSE" in
    reduced|full) ;;
    *)
        echo "ERROR: MOSAIC_CUT_AND_CHOOSE must be 'reduced' or 'full' (got '$MOSAIC_CUT_AND_CHOOSE')" >&2
        exit 1
        ;;
esac

# The full circuit is generated from this run's counterproof vkey, so the bridge startup
# checks pass on their merits and must stay on; skipping them would silently drop the
# coverage the mode exists for (see BRIDGE_DEV_MODE in sp1-env.bash.sample).
# A circuit for the sample BLS12-381 key (BRIDGE_COUNTERPROOF_BLS_SAMPLE_BIN) embeds that key,
# not the counterproof vkey, so the startup check cannot pass and dev mode is allowed.
if [ "$MOSAIC_CIRCUIT_MODE" = "full" ] && [ "${BRIDGE_DEV_MODE:-}" = "1" ] \
    && [ -z "${BRIDGE_COUNTERPROOF_BLS_SAMPLE_BIN:-}" ]; then
    echo "ERROR: MOSAIC_CIRCUIT_MODE=full requires BRIDGE_DEV_MODE=0; set it in sp1-env.bash" >&2
    exit 1
fi

# Set an explicit finite limit so bitcoind (and other
# subprocesses) inherit a sane value.
ulimit -n 10240

# Move to project root for cargo builds
pushd .. > /dev/null

# Resolve a dependency's git ref pinned in Cargo.toml.
extract_cargo_git_ref() {
    local crate="$1"
    local dep_line
    dep_line=$(grep -E "^[[:space:]]*${crate}[[:space:]]*=" Cargo.toml | head -n 1)
    if [[ "$dep_line" =~ (rev|tag|branch)[[:space:]]*=[[:space:]]*\"([^\"]+)\" ]]; then
        echo "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
        return
    fi
    echo "ERROR: failed to extract ${crate} git ref from Cargo.toml" >&2
    exit 1
}

# Pin the asm ref once; sp1-setup.bash and the asm-runner install both consume it.
read -r ASM_REF_TYPE ASM_REF < <(extract_cargo_git_ref strata-asm-worker)

# Configure build parameters based on environment
if [ $CI_COVERAGE ]; then
    echo "Building bridge node with coverage"
    COV_TARGET_DIR=$(realpath target)"/llvm-cov-target"
    mkdir -p $COV_TARGET_DIR
    export LLVM_PROFILE_FILE=$COV_TARGET_DIR"/strata-%p-%m.profraw"
    RUSTFLAGS="-Cinstrument-coverage"
    CARGO_ARGS="--target-dir $COV_TARGET_DIR"
    BIN_PATH=$COV_TARGET_DIR/debug
elif [ "$CARGO_DEBUG" = 0 ]; then
    CARGO_ARGS="--release"
    mkdir -p target/release
    BIN_PATH=$(realpath target/release/)
else
    CARGO_ARGS=""
    mkdir -p target/debug
    BIN_PATH=$(realpath target/debug/)
fi

# Validate the external Bitcoin contract (network-extbtc env) before the slow build.
if [ "$BRIDGE_EXTERNAL_BITCOIN" = "1" ]; then
    : "${BITCOIN_RPC_URL:?set BITCOIN_RPC_URL=http://host:port for external bitcoin}"
    : "${BITCOIN_RPC_USER:?set BITCOIN_RPC_USER for external bitcoin}"
    : "${BITCOIN_RPC_PASSWORD:?set BITCOIN_RPC_PASSWORD for external bitcoin}"
    : "${BITCOIN_ZMQ_HOST:?set BITCOIN_ZMQ_HOST for external bitcoin}"
    : "${BITCOIN_ZMQ_HASHBLOCK_PORT:?set BITCOIN_ZMQ_HASHBLOCK_PORT for external bitcoin}"
    : "${BITCOIN_ZMQ_HASHTX_PORT:?set BITCOIN_ZMQ_HASHTX_PORT for external bitcoin}"
    : "${BITCOIN_ZMQ_RAWBLOCK_PORT:?set BITCOIN_ZMQ_RAWBLOCK_PORT for external bitcoin}"
    : "${BITCOIN_ZMQ_RAWTX_PORT:?set BITCOIN_ZMQ_RAWTX_PORT for external bitcoin}"
    : "${BITCOIN_ZMQ_SEQUENCE_PORT:?set BITCOIN_ZMQ_SEQUENCE_PORT for external bitcoin}"
    echo "External bitcoin mode: $BITCOIN_RPC_URL (zmq $BITCOIN_ZMQ_HOST), use env 'network-extbtc'"
fi

# Full circuit mode prerequisites, checked before the slow guest builds. A caller-provided
# MOSAIC_CIRCUIT_PATH skips generation; that is only valid while the counterproof vkey it
# was generated from is unchanged, which the bridge startup check enforces under
# BRIDGE_DEV_MODE=0. Otherwise the disk preflight runs here and again before generation.
source functional-tests/g16-setup.bash
if [ "$MOSAIC_CIRCUIT_MODE" = "full" ]; then
    if [ "$BRIDGE_PROOF_SP1" != "1" ]; then
        echo "ERROR: MOSAIC_CIRCUIT_MODE=full requires BRIDGE_PROOF_SP1=1 (the circuit embeds this run's counterproof vkey)" >&2
        exit 1
    fi
    # sp1-setup.bash defaults SP1_PROVER to mock; catch that here rather than after the
    # hour-long circuit generation and mosaic setup.
    if [ "${SP1_PROVER:-mock}" = "mock" ]; then
        echo "ERROR: MOSAIC_CIRCUIT_MODE=full requires a real SP1 prover (SP1_PROVER=cpu|cuda|network), not mock" >&2
        exit 1
    fi
    # g16 generation builds the circuit for the counterproof vkey; one for the sample
    # BLS12-381 key has to be supplied.
    if [ -n "${BRIDGE_COUNTERPROOF_BLS_SAMPLE_BIN:-}" ] && [ -z "${MOSAIC_CIRCUIT_PATH:-}" ]; then
        echo "ERROR: BRIDGE_COUNTERPROOF_BLS_SAMPLE_BIN requires MOSAIC_CIRCUIT_PATH (a circuit for the sample key)" >&2
        exit 1
    fi
    if [ -n "${MOSAIC_CIRCUIT_PATH:-}" ]; then
        if [ ! -f "$MOSAIC_CIRCUIT_PATH" ]; then
            echo "ERROR: MOSAIC_CIRCUIT_PATH=$MOSAIC_CIRCUIT_PATH does not exist" >&2
            exit 1
        fi
        export MOSAIC_CIRCUIT_PATH="$(realpath "$MOSAIC_CIRCUIT_PATH")"
        echo "using pre-generated circuit $MOSAIC_CIRCUIT_PATH (skipping g16 generation)"
    else
        g16_disk_preflight
    fi
fi

source functional-tests/sp1-setup.bash

# Full circuit mode: kick off the g16 circuit generation in the background right
# after the guest build (the circuit embeds this run's counterproof vkey), so it
# overlaps the remaining builds and installs; the wait sits just before entry.py.
if [ "$MOSAIC_CIRCUIT_MODE" = "full" ] && [ -z "${MOSAIC_CIRCUIT_PATH:-}" ]; then
    trap g16_cleanup_on_exit EXIT
    g16_start_generation
fi

# Build all required binaries (only strata-bridge and secret-service gets coverage instrumentation)
RUSTFLAGS="$RUSTFLAGS" cargo build --bin strata-bridge $CARGO_ARGS $BRIDGE_FEATURES
RUSTFLAGS="$RUSTFLAGS" cargo build -p secret-service --bin secret-service $CARGO_ARGS
cargo build --bin dev-cli $CARGO_ARGS
cargo build -p strata-bridge-dbtool --bin strata-bridge-dbtool $CARGO_ARGS

read -r MOSAIC_REF_TYPE MOSAIC_REF < <(extract_cargo_git_ref mosaic-rpc-api)
# The feature only sets N_CIRCUITS/N_OPEN_CIRCUITS (5/3 reduced vs 181/174 full); which
# circuit runs is MOSAIC_CIRCUIT_MODE's job, keep the two axes separate.
MOSAIC_FEATURES="--features=reduced-circuits"
if [ "$MOSAIC_CUT_AND_CHOOSE" = "full" ]; then
    MOSAIC_FEATURES=""
fi
echo "installing mosaic ($MOSAIC_REF_TYPE $MOSAIC_REF) [circuit: $MOSAIC_CIRCUIT_MODE, cut-and-choose: $MOSAIC_CUT_AND_CHOOSE]"
mkdir -p functional-tests/_dd/.bin
CARGO_LOCAL_BIN=$(realpath "functional-tests/_dd/.bin")
export PATH="$CARGO_LOCAL_BIN/bin:$PATH"
RUSTFLAGS="" cargo install \
    --locked \
    --git https://github.com/alpenlabs/mosaic \
    "--$MOSAIC_REF_TYPE" "$MOSAIC_REF" \
    $MOSAIC_FEATURES \
    --root "$CARGO_LOCAL_BIN" \
    mosaic

# Real SP1 ASM/Moho proving needs the asm-runner's `sp1` feature (the Sp1 backend).
ASM_RUNNER_FEATURES=""
if [ "$BRIDGE_PROOF_SP1_ASM" = "1" ]; then
    ASM_RUNNER_FEATURES="--features sp1"
fi
# ASM_RUNNER_LOCAL_PATH installs the runner from a local asm checkout instead of the pinned ref.
if [ -n "${ASM_RUNNER_LOCAL_PATH:-}" ]; then
    echo "installing strata-asm-runner from $ASM_RUNNER_LOCAL_PATH $ASM_RUNNER_FEATURES"
    RUSTFLAGS="" cargo install \
        --locked \
        --path "$ASM_RUNNER_LOCAL_PATH/bin/asm-runner" \
        $ASM_RUNNER_FEATURES \
        --root "$CARGO_LOCAL_BIN"
else
    echo "installing strata-asm-runner ($ASM_REF_TYPE $ASM_REF) $ASM_RUNNER_FEATURES"
    RUSTFLAGS="" cargo install \
        --locked \
        --git https://github.com/alpenlabs/asm \
        "--$ASM_REF_TYPE" "$ASM_REF" \
        $ASM_RUNNER_FEATURES \
        --root "$CARGO_LOCAL_BIN" \
        strata-asm-runner
fi

export PATH=$BIN_PATH:$PATH
popd > /dev/null

# Block on the backgrounded circuit generation; exports MOSAIC_CIRCUIT_PATH for
# the mosaic node configs, or exits non-zero so entry.py never starts against a
# missing circuit.
if [ "$MOSAIC_CIRCUIT_MODE" = "full" ] && [ -n "${G16_GEN_PID:-}" ]; then
    g16_wait_for_circuit
fi
uv run python entry.py "$@"
