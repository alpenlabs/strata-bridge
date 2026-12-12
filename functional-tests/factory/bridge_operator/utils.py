import os
from dataclasses import asdict, replace
from pathlib import Path

import toml

from constants import (
    NATIVE_TEST_BRIDGE_PROOF_SIGNING_KEY,
    NATIVE_TEST_BRIDGE_PROOF_VERIFYING_KEY,
    NATIVE_TEST_COUNTERPROOF_SIGNING_KEY,
    NATIVE_TEST_COUNTERPROOF_VERIFYING_KEY,
)
from utils.utils import OperatorKeyInfo

from .config_cfg import (
    AsmRpcConfig,
    BridgeConfigParams,
    BridgeOperatorConfig,
    BtcClientConfig,
    BtcZmqConfig,
    DbConfig,
    Duration,
    FdbRetryConfig,
    MetricsConfig,
    MosaicConfig,
    MosaicPeerConfig,
    OperatorWalletConfig,
    P2pConfig,
    P2pPeerConfig,
    ProofBackendConfig,
    RpcConfig,
    SecretServiceClientConfig,
)
from .params_cfg import Admin, BridgeOperatorParams, BridgeProtocolParams, Keys, ScheduledOperator

DEFAULT_INITIAL_HEARBEAT_DELAY_SECS = 10


def zmq_connection_string(port: int, host: str = "127.0.0.1") -> str:
    return f"tcp://{host}:{port}"


def generate_config_toml(
    bitcoind_props: dict,
    s2_props: dict,
    fdb_props: dict,
    asm_props: dict,
    rpc_port: int,
    my_p2p_addr: str,
    p2p_peers: list[P2pPeerConfig],
    output_path: str,
    tls_dir: str,
    bridge_config_params: BridgeConfigParams,
    mosaic_peers: list[str],
    mosaic_rpc: str,
    heartbeat_delay_factor: int = 1,  # no delay by default
    metrics_listener_addr: str | None = None,
    wallet_data_dir: str | None = None,
):
    mtls_dir = Path(tls_dir)
    # Wallet chain state persists next to the node's config by default, so a restarted node in a
    # test resumes from where it stopped exactly as a deployed node would.
    if wallet_data_dir is None:
        wallet_data_dir = str((Path(output_path).parent / "wallet").resolve())
    total_peers = len(p2p_peers) + 1  # +1 for self

    # Read connection details from props; defaults preserve the spawn-path behavior.
    rpc_host = bitcoind_props.get("rpc_host", "127.0.0.1")
    rpc_user = bitcoind_props.get("rpc_user", "user")
    rpc_pass = bitcoind_props.get("rpc_password", "password")
    zmq_host = bitcoind_props.get("zmq_host", "127.0.0.1")

    nag_interval_secs = bridge_config_params.nag_interval_ms // 1000
    nag_interval_nanos = (bridge_config_params.nag_interval_ms % 1000) * 1_000_000

    config = BridgeOperatorConfig(
        num_threads=None,
        thread_stack_size=None,
        nag_interval=Duration(secs=nag_interval_secs, nanos=nag_interval_nanos),
        retry_interval=Duration(secs=bridge_config_params.retry_interval_secs, nanos=0),
        min_withdrawal_fulfillment_window=bridge_config_params.min_withdrawal_fulfillment_window,
        shutdown_timeout=Duration(secs=30, nanos=0),
        cooperative_payout_timeout=bridge_config_params.cooperative_payout_timeout,
        proof_delay_blocks=bridge_config_params.proof_delay_blocks,
        proof_retry_blocks=bridge_config_params.proof_retry_blocks,
        counterproof_delay_blocks=bridge_config_params.counterproof_delay_blocks,
        max_fee_rate=bridge_config_params.max_fee_rate,
        max_active_deposits=bridge_config_params.max_active_deposits,
        dev=bridge_config_params.dev or _dev_mode_from_env(),
        allow_unsafe_timelocks=bridge_config_params.allow_unsafe_timelocks,
        secret_service_client=SecretServiceClientConfig(
            server_addr=f"127.0.0.1:{s2_props.get('s2_port')}",
            server_hostname="secret-service",
            timeout=1000,
            cert=str(mtls_dir / "cert.pem"),
            key=str(mtls_dir / "key.pem"),
            service_ca=str(mtls_dir / "s2.ca.pem"),
        ),
        btc_client=BtcClientConfig(
            url=f"http://{rpc_host}:{bitcoind_props.get('rpc_port')}",
            user=rpc_user,
            pass_=rpc_pass,
            retry_count=3,
            retry_interval=1000,
        ),
        db=DbConfig(
            cluster_file_path=fdb_props["cluster_file"],
            root_directory=fdb_props["root_directory"],
            tls=None,
            retry=FdbRetryConfig(retry_limit=5, timeout=Duration(secs=5, nanos=0)),
        ),
        p2p=P2pConfig(
            idle_connection_timeout=Duration(secs=1000, nanos=0),
            listening_addr=my_p2p_addr,
            peers=p2p_peers,
            num_threads=4,
            dial_timeout=Duration(secs=1, nanos=0),
            general_timeout=Duration(secs=0, nanos=250_000_000),
            connection_check_interval=Duration(secs=0, nanos=100_000_000),
            gossipsub_heartbeat_initial_delay=Duration(
                secs=heartbeat_delay_factor * DEFAULT_INITIAL_HEARBEAT_DELAY_SECS, nanos=0
            ),
            gossipsub_forward_queue_duration=Duration(secs=60, nanos=0),
            gossipsub_publish_queue_duration=Duration(secs=60, nanos=0),
            peer_reconnect_interval=Duration(secs=1, nanos=0),
            # Configure gossipsub mesh for small network
            # Each operator can only see n-1 peers, so mesh_n_low must be <= n-1
            gossipsub_mesh_n=total_peers - 1,
            gossipsub_mesh_n_low=1,
            gossipsub_mesh_n_high=total_peers,
            # Use permissive scoring for test networks (disables penalties for localhost testing)
            gossipsub_scoring_preset="permissive",
        ),
        rpc=RpcConfig(rpc_addr=f"127.0.0.1:{rpc_port}", refresh_interval=Duration(secs=1, nanos=0)),
        asm_rpc=AsmRpcConfig(
            rpc_url=f"http://127.0.0.1:{asm_props['rpc_port']}",
            request_timeout=Duration(secs=2, nanos=0),
            max_retries=10,
            retry_initial_delay=Duration(secs=1, nanos=0),
            retry_max_delay=Duration(secs=60, nanos=0),
            retry_multiplier=2,
        ),
        btc_zmq=BtcZmqConfig(
            hashblock_connection_string=zmq_connection_string(
                bitcoind_props["zmq_hashblock"], zmq_host
            ),
            hashtx_connection_string=zmq_connection_string(bitcoind_props["zmq_hashtx"], zmq_host),
            rawblock_connection_string=zmq_connection_string(
                bitcoind_props["zmq_rawblock"], zmq_host
            ),
            rawtx_connection_string=zmq_connection_string(bitcoind_props["zmq_rawtx"], zmq_host),
            sequence_connection_string=zmq_connection_string(
                bitcoind_props["zmq_sequence"], zmq_host
            ),
        ),
        operator_wallet=OperatorWalletConfig(claim_funding_pool_size=32, data_dir=wallet_data_dir),
        mosaic=MosaicConfig(
            rpc_url=mosaic_rpc,
            # Listed in descending index order so that every run exercises peer resolution that
            # does not depend on entry order.
            peers=[
                MosaicPeerConfig(operator_idx=i, peer_id=peer_id)
                for i, peer_id in reversed(list(enumerate(mosaic_peers)))
            ],
            retry_delay=Duration(secs=2, nanos=0),
            max_retries=1000,
            poll_interval=Duration(secs=2, nanos=0),
        ),
        bridge_proof=_build_bridge_proof_config(),
        counterproof=_build_counterproof_config(),
        metrics=(
            MetricsConfig(prometheus_listener_addr=metrics_listener_addr)
            if metrics_listener_addr
            else None
        ),
    )

    with open(output_path, "w") as f:
        config_dict = _strip_nones(asdict(config))
        # Fix the 'pass_' field name back to 'pass' for TOML
        config_dict["btc_client"]["pass"] = config_dict["btc_client"].pop("pass_")
        toml.dump(config_dict, f)


def _dev_mode_from_env() -> bool:
    """Env-wide opt-out of the bridge's startup consistency checks.

    Set by the SP1 proof workflow: the checked-in Mosaic circuit fixture pins an all-zero
    counterproof vkey, which never matches the freshly built SP1 counterproof ELF, so the
    startup check aborts every bridge before the proof tests can run. MOSAIC_CIRCUIT_MODE=full
    generates a circuit from that vkey (STR-3889), so it is only needed under the toy circuit.
    """
    return os.environ.get("BRIDGE_DEV_MODE") == "1"


def _deferred_moho_elf() -> str | None:
    """Moho guest ELF whose proofs the bridge guests verify as SP1 compressed proofs."""
    return os.environ.get("BRIDGE_PROOF_DEFERRED_MOHO_ELF") or None


def _build_bridge_proof_config() -> ProofBackendConfig:
    sp1_elf = os.environ.get("BRIDGE_PROOF_SP1_ELF")
    if sp1_elf:
        return ProofBackendConfig(kind="sp1", elf_path=sp1_elf, moho_elf_path=_deferred_moho_elf())
    return ProofBackendConfig(
        kind="native",
        schnorr_signing_key=NATIVE_TEST_BRIDGE_PROOF_SIGNING_KEY,
    )


def _build_counterproof_config() -> ProofBackendConfig:
    sp1_elf = os.environ.get("BRIDGE_COUNTERPROOF_SP1_ELF")
    if sp1_elf:
        return ProofBackendConfig(kind="sp1", elf_path=sp1_elf, moho_elf_path=_deferred_moho_elf())
    return ProofBackendConfig(
        kind="native",
        schnorr_signing_key=NATIVE_TEST_COUNTERPROOF_SIGNING_KEY,
    )


def resolve_bridge_proof_predicate() -> str:
    """Predicate string matching the active bridge-proof backend."""
    sp1_elf = os.environ.get("BRIDGE_PROOF_SP1_ELF")
    if sp1_elf:
        predicate_path = Path(sp1_elf).with_suffix(".predicate")
        return predicate_path.read_text().strip()
    return f"Bip340Schnorr:{NATIVE_TEST_BRIDGE_PROOF_VERIFYING_KEY}"


def resolve_counterproof_predicate() -> str:
    """Predicate string matching the active counterproof backend."""
    sp1_elf = os.environ.get("BRIDGE_COUNTERPROOF_SP1_ELF")
    if sp1_elf:
        predicate_path = Path(sp1_elf).with_suffix(".predicate")
        return predicate_path.read_text().strip()
    return f"Bip340Schnorr:{NATIVE_TEST_COUNTERPROOF_VERIFYING_KEY}"


def generate_params_toml(
    output_path: str,
    operator_key_infos: list[OperatorKeyInfo],
    genesis_height: int,
    bridge_protocol_params: BridgeProtocolParams,
):
    """
    Generate bridge operator params.toml file using operator keys.

    Args:
        output_path: Path to write the params.toml file
        operator_key_infos: List of OperatorKeys containing MUSIG2_KEY and P2P_KEY
        genesis_height: Bridge genesis height used for chain scanning start
        bridge_protocol_params: Bridge parameters for this test env
    """
    operators = [
        ScheduledOperator(
            index=index,
            covenant_key=key.MUSIG2_KEY,
            p2p_key=key.P2P_KEY,
            payout_descriptor=key.GENERAL_WALLET_DESCRIPTOR,
            activation_height=genesis_height,
        )
        for index, key in enumerate(operator_key_infos)
    ]
    admin_pubkeys = [key.MUSIG2_KEY for key in operator_key_infos]

    # Resolve the predicate from the active backend unless the test pinned one explicitly.
    protocol = bridge_protocol_params
    if protocol.bridge_proof_predicate is None:
        protocol = replace(protocol, bridge_proof_predicate=resolve_bridge_proof_predicate())
    if protocol.counterproof_predicate is None:
        protocol = replace(protocol, counterproof_predicate=resolve_counterproof_predicate())

    params = BridgeOperatorParams(
        network="regtest",
        genesis_height=genesis_height,
        keys=Keys(
            admin=Admin(pubkeys=admin_pubkeys, threshold=min(2, len(admin_pubkeys))),
            operators=operators,
        ),
        protocol=protocol,
    )

    with open(output_path, "w") as f:
        toml.dump(_strip_nones(asdict(params)), f)


def _strip_nones(value):
    if isinstance(value, dict):
        return {k: _strip_nones(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_strip_nones(x) for x in value]
    return value
