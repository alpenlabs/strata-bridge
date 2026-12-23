import json
import os
import subprocess
import tempfile
from dataclasses import asdict

import toml

from factory.bridge_operator.params_cfg import (
    Admin,
    BridgeOperatorParams,
    BridgeProtocolParams,
    Keys,
    ScheduledOperator,
)
from rpc.asm_types import CheckpointTip
from rpc.types import RpcCovenantId
from utils.utils import OperatorKeyInfo

BINARY_PATH = "dev-cli"
EE_ADDRESS = "70997970C51812dc3A010C7d01b50e0d17dc79C8"

# Default genesis height used by dev-cli params when not provided by the test.
DEFAULT_GENESIS_HEIGHT = 101


class DevCli:
    def __init__(
        self,
        bitcoind_props: dict,
        operator_key_infos: list[OperatorKeyInfo] | None = None,
        bridge_protocol_params=None,
    ):
        self.bitcoind_props = bitcoind_props
        self.operator_key_infos = operator_key_infos or []
        self.bridge_protocol_params = bridge_protocol_params
        self.temp_dir = tempfile.mkdtemp()
        # Without operators there is nothing to put in a params file; only the commands that do
        # not read one (`wallet-birthday`) work on such a wrapper.
        self._params_path = self._create_params_file() if self.operator_key_infos else None

    @property
    def params_path(self) -> str:
        if self._params_path is None:
            raise RuntimeError("DevCli was created without operator keys, so it has no params file")
        return self._params_path

    def _create_params_file(self) -> str:
        p = self.bridge_protocol_params or BridgeProtocolParams()

        operators = [
            ScheduledOperator(
                index=index,
                covenant_key=key.MUSIG2_KEY,
                p2p_key=key.P2P_KEY,
                payout_descriptor=key.GENERAL_WALLET_DESCRIPTOR,
                activation_height=DEFAULT_GENESIS_HEIGHT,
            )
            for index, key in enumerate(self.operator_key_infos)
        ]
        # use the operator keys as the admin keys for simplicity
        admin_pubkeys = [key.MUSIG2_KEY for key in self.operator_key_infos]

        params = BridgeOperatorParams(
            network="regtest",
            genesis_height=DEFAULT_GENESIS_HEIGHT,
            keys=Keys(
                admin=Admin(pubkeys=admin_pubkeys, threshold=min(2, len(admin_pubkeys))),
                operators=operators,
            ),
            protocol=p,
        )

        params_path = os.path.join(self.temp_dir, "params.toml")
        with open(params_path, "w") as f:
            toml.dump(_strip_nones(asdict(params)), f)

        return params_path

    def _run_command(self, args: list[str]) -> str:
        cmd = [BINARY_PATH] + args
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return result.stdout
        except subprocess.CalledProcessError as e:
            error_msg = f"Command failed with exit code {e.returncode}:\n"
            error_msg += f"Command: {' '.join(cmd)}\n"
            if e.stdout:
                error_msg += f"Stdout: {e.stdout}\n"
            if e.stderr:
                error_msg += f"Stderr: {e.stderr}\n"
            raise RuntimeError(error_msg) from e

    def send_deposit_request(
        self, bridge_node_url: str | None = None, unchecked: bool = False
    ) -> str:
        """Broadcast a DRT and return its txid.

        The DRT is built for the covenant that the bridge node at `bridge_node_url` reports as
        current and ready, or, when `unchecked`, for the aggregate key of every operator in the
        params file without asking a bridge node. Exactly one of the two must be given.
        """
        if unchecked:
            assert bridge_node_url is None, "pass either a bridge node or unchecked"
            target = ["--unchecked"]
        else:
            assert bridge_node_url is not None, "a bridge node or unchecked is required"
            target = ["--bridge-node-url", bridge_node_url]

        rpc_port = self.bitcoind_props["rpc_port"]  # fail fast if missing
        wallet = self.bitcoind_props.get("walletname", "testwallet")

        args = [
            "bridge-in",
            *target,
            "--btc-url",
            f"http://127.0.0.1:{rpc_port}/wallet/{wallet}",
            "--btc-user",
            self.bitcoind_props.get("rpc_user", "user"),
            "--btc-pass",
            self.bitcoind_props.get("rpc_password", "password"),
            "--params",
            self.params_path,
            "--ee-address",
            EE_ADDRESS,
        ]

        res = self._run_command(args)
        # HACK: (@Rajil1213) parse raw stdout to extract txid
        txid = res.splitlines()[-1].split("=")[-1].strip()
        return txid

    def send_defcon1(self, seqno: int = 1) -> str:
        """Publish a Defcon1 admin tx activating the ASM safe harbour.

        The test ASM params configure the security council as the operators' musig2 keys
        with threshold 1, so operator 0's seed signs as the council (signer index 0).
        """
        rpc_port = self.bitcoind_props["rpc_port"]  # fail fast if missing
        wallet = self.bitcoind_props.get("walletname", "testwallet")

        args = [
            "defcon1",
            "--btc-url",
            f"http://127.0.0.1:{rpc_port}/wallet/{wallet}",
            "--btc-user",
            self.bitcoind_props.get("rpc_user", "user"),
            "--btc-pass",
            self.bitcoind_props.get("rpc_password", "password"),
            "--seed",
            self.operator_key_infos[0].SEED,
            "--seqno",
            str(seqno),
        ]

        res = self._run_command(args)
        # HACK: (@Rajil1213) parse raw stdout to extract txid
        txid = res.splitlines()[-1].split("=")[-1].strip()
        return txid

    def send_operator_set_update(
        self,
        seqno: int,
        add_keys: list[str] | None = None,
        remove_indices: list[int] | None = None,
    ) -> str:
        """Publish an admin tx adding `add_keys` and removing the operators at `remove_indices`.

        The test ASM params configure the strata administrator as the operators' musig2 keys
        with threshold 1, so operator 0's seed signs as the administrator (signer index 0).
        ASM enacts the update once the tx is buried by its operator-update confirmation depth.
        """
        add_keys = add_keys or []
        remove_indices = remove_indices or []
        assert add_keys or remove_indices, "an operator set update needs a change"

        rpc_port = self.bitcoind_props["rpc_port"]  # fail fast if missing
        wallet = self.bitcoind_props.get("walletname", "testwallet")

        args = [
            "operator-set-update",
            "--btc-url",
            f"http://127.0.0.1:{rpc_port}/wallet/{wallet}",
            "--btc-user",
            self.bitcoind_props.get("rpc_user", "user"),
            "--btc-pass",
            self.bitcoind_props.get("rpc_password", "password"),
            "--seed",
            self.operator_key_infos[0].SEED,
            "--seqno",
            str(seqno),
        ]
        for key in add_keys:
            args += ["--add", key]
        for index in remove_indices:
            args += ["--remove", str(index)]

        res = self._run_command(args)
        # HACK: (@Rajil1213) parse raw stdout to extract txid
        txid = res.splitlines()[-1].split("=")[-1].strip()
        return txid

    def send_mock_checkpoint(
        self,
        checkpoint_tip: CheckpointTip | None,
        num_ol_slots: int,
        num_withdrawals: int = 1,
        genesis_l1_height: int = 101,
        assignee_node_idx: int = 0,
    ) -> str:
        ol_start_slot = checkpoint_tip.l2_commitment.slot if checkpoint_tip else 0
        ol_end_slot = ol_start_slot + num_ol_slots
        epoch = (checkpoint_tip.epoch + 1) if checkpoint_tip else 1

        rpc_port = self.bitcoind_props["rpc_port"]  # fail fast if missing
        wallet = self.bitcoind_props.get("walletname", "testwallet")

        args = [
            "create-and-publish-mock-checkpoint",
            "--btc-url",
            f"http://127.0.0.1:{rpc_port}/wallet/{wallet}",
            "--btc-user",
            self.bitcoind_props.get("rpc_user", "user"),
            "--btc-pass",
            self.bitcoind_props.get("rpc_password", "password"),
            "--num-withdrawals",
            str(num_withdrawals),
            "--genesis-l1-height",
            str(genesis_l1_height),
            "--ol-start-slot",
            str(ol_start_slot),
            "--ol-end-slot",
            str(ol_end_slot),
            "--epoch",
            str(epoch),
            "--assignee-node-idx",
            str(assignee_node_idx),
            "--params",
            self.params_path,
        ]

        res = self._run_command(args)
        # HACK: (@Rajil1213) parse raw stdout to extract txid
        txid = res.splitlines()[-1].split("=")[-1].strip()
        return txid

    def send_mock_checkpoint_from_tip(
        self,
        asm_rpc,
        block_hash: str,
        num_ol_slots: int,
        num_withdrawals=1,
        assignee_node_idx: int = 0,
        genesis_l1_height: int = 101,
    ) -> str:
        """Query the current checkpoint tip and send a mock checkpoint advancing by num_ol_slots.

        If no checkpoint tip exists (first checkpoint case), defaults are used (epoch=1, slot=0).
        """
        raw_tip = asm_rpc.strata_asm_getCheckpointTip(block_hash)
        tip = CheckpointTip.from_dict(raw_tip) if raw_tip is not None else None
        return self.send_mock_checkpoint(
            checkpoint_tip=tip,
            num_ol_slots=num_ol_slots,
            num_withdrawals=num_withdrawals,
            genesis_l1_height=genesis_l1_height,
            assignee_node_idx=assignee_node_idx,
        )

    def send_contest(
        self,
        deposit_idx: int,
        operator_idx: int,
        bridge_node_url: str,
        contester_node_idx: int,
        seed: str = "",
    ):
        rpc_port = self.bitcoind_props["rpc_port"]  # fail fast if missing
        wallet = self.bitcoind_props.get("walletname", "testwallet")

        args = [
            "contest",
            "--btc-url",
            f"http://127.0.0.1:{rpc_port}/wallet/{wallet}",
            "--btc-user",
            self.bitcoind_props.get("rpc_user", "user"),
            "--btc-pass",
            self.bitcoind_props.get("rpc_password", "password"),
            "--params",
            self.params_path,
            "--deposit-idx",
            str(deposit_idx),
            "--operator-idx",
            str(operator_idx),
            "--bridge-node-url",
            bridge_node_url,
            "--contester-node-idx",
            str(contester_node_idx),
            "--seed",
            seed,
        ]

        res = self._run_command(args)
        # HACK: (@Rajil1213) parse raw stdout to extract txid
        txid = res.splitlines()[-1].split("=")[-1].strip()
        return txid

    def send_claim(
        self,
        deposit_idx: int,
        operator_idx: int,
        bridge_node_url: str,
        seed: str,
    ):
        rpc_port = self.bitcoind_props["rpc_port"]  # fail fast if missing
        wallet = self.bitcoind_props.get("walletname", "testwallet")

        args = [
            "claim",
            "--btc-url",
            f"http://127.0.0.1:{rpc_port}/wallet/{wallet}",
            "--btc-user",
            self.bitcoind_props.get("rpc_user", "user"),
            "--btc-pass",
            self.bitcoind_props.get("rpc_password", "password"),
            "--params",
            self.params_path,
            "--deposit-idx",
            str(deposit_idx),
            "--operator-idx",
            str(operator_idx),
            "--bridge-node-url",
            bridge_node_url,
            "--seed",
            seed,
        ]

        res = self._run_command(args)
        # HACK: (@Rajil1213) parse raw stdout to extract txid
        txid = res.splitlines()[-1].split("=")[-1].strip()
        return txid

    def send_bridge_proof(
        self,
        deposit_idx: int,
        operator_idx: int,
        bridge_node_url: str,
        seed: str,
    ):
        rpc_port = self.bitcoind_props["rpc_port"]  # fail fast if missing
        wallet = self.bitcoind_props.get("walletname", "testwallet")

        args = [
            "bridge-proof",
            "--btc-url",
            f"http://127.0.0.1:{rpc_port}/wallet/{wallet}",
            "--btc-user",
            self.bitcoind_props.get("rpc_user", "user"),
            "--btc-pass",
            self.bitcoind_props.get("rpc_password", "password"),
            "--params",
            self.params_path,
            "--deposit-idx",
            str(deposit_idx),
            "--operator-idx",
            str(operator_idx),
            "--bridge-node-url",
            bridge_node_url,
            "--seed",
            seed,
        ]

        res = self._run_command(args)
        # HACK: (@Rajil1213) parse raw stdout to extract txid
        txid = res.splitlines()[-1].split("=")[-1].strip()
        return txid

    def _unstaking_intent_args(
        self,
        operator_idx: int,
        bridge_node_url: str,
        seed: str,
        covenant: RpcCovenantId | None = None,
    ) -> list[str]:
        rpc_port = self.bitcoind_props["rpc_port"]  # fail fast if missing

        args = [
            "unstaking-intent",
            "--btc-url",
            f"http://127.0.0.1:{rpc_port}",
            "--btc-user",
            self.bitcoind_props.get("rpc_user", "user"),
            "--btc-pass",
            self.bitcoind_props.get("rpc_password", "password"),
            "--params",
            self.params_path,
            "--operator-idx",
            str(operator_idx),
            "--bridge-node-url",
            bridge_node_url,
            "--seed",
            seed,
            "--wallet-dir",
            self.temp_dir,
        ]
        if covenant is not None:
            args += [
                "--covenant-aggregate-pubkey",
                covenant.aggregate_pubkey,
                "--covenant-activation-height",
                str(covenant.activation_height),
            ]
        return args

    def send_unstaking_intent(
        self,
        operator_idx: int,
        bridge_node_url: str,
        seed: str,
        covenant: RpcCovenantId | None = None,
    ):
        """Post `operator_idx`'s unstaking intent for its stake in `covenant`, by default the
        bridge node's current covenant.

        Returns the unstaking intent txid.
        """
        args = self._unstaking_intent_args(operator_idx, bridge_node_url, seed, covenant)
        res = self._run_command(args)
        # HACK: (@Rajil1213) parse raw stdout to extract txid
        txid = res.splitlines()[-1].split("=")[-1].strip()
        return txid

    def dry_run_unstaking_intent(self, operator_idx: int, bridge_node_url: str, seed: str) -> str:
        """Test `operator_idx`'s unstaking intent package for its stake in the bridge node's
        current covenant without posting it.

        Returns the signed unstaking intent as hex.
        """
        args = self._unstaking_intent_args(operator_idx, bridge_node_url, seed)
        # The last line is the `submitpackage` argument: the intent, then its CPFP child.
        intent, _child = json.loads(self._run_command([*args, "--dry-run"]).splitlines()[-1])
        return intent

    def _wallet_birthday_args(
        self,
        general_address: str,
        reserved_address: str,
        *,
        explorer_url: str | None = None,
        expect_height: int | None = None,
        expect_block_hash: str | None = None,
        rpc_timeout: int | None = None,
    ) -> list[str]:
        rpc_port = self.bitcoind_props["rpc_port"]  # fail fast if missing
        wallet = self.bitcoind_props.get("walletname", "testwallet")
        optional = {
            "--explorer-url": explorer_url,
            "--expect-height": expect_height,
            "--expect-block-hash": expect_block_hash,
            "--rpc-timeout": rpc_timeout,
        }

        args = [
            "wallet-birthday",
            "--btc-url",
            f"http://127.0.0.1:{rpc_port}/wallet/{wallet}",
            "--btc-user",
            self.bitcoind_props.get("rpc_user", "user"),
            "--btc-pass",
            self.bitcoind_props.get("rpc_password", "password"),
            "--general-address",
            general_address,
            "--reserved-address",
            reserved_address,
        ]
        for flag, value in optional.items():
            if value is not None:
                args += [flag, str(value)]
        return args

    def wallet_birthday(
        self,
        general_address: str,
        reserved_address: str,
        explorer_url: str | None = None,
        rpc_timeout: int | None = None,
    ) -> dict:
        """Compute the `[operator_wallet]` bootstrap checkpoint for the two wallet addresses.

        Returns the printed table: `bootstrap_height` and `bootstrap_block_hash`.
        `rpc_timeout` is `--rpc-timeout` in seconds; the tool's default when omitted.
        """
        args = self._wallet_birthday_args(
            general_address, reserved_address, explorer_url=explorer_url, rpc_timeout=rpc_timeout
        )
        res = self._run_command(args)
        # Tracing shares stdout with the printed table, which is the last thing printed.
        table = res[res.index("[operator_wallet]") :]
        return toml.loads(table)["operator_wallet"]

    def verify_wallet_birthday(
        self,
        general_address: str,
        reserved_address: str,
        expect_height: int,
        expect_block_hash: str | None = None,
        explorer_url: str | None = None,
    ) -> bool:
        """Whether a configured pair passes `wallet-birthday`'s verify mode, i.e. its exit code."""
        args = self._wallet_birthday_args(
            general_address,
            reserved_address,
            explorer_url=explorer_url,
            expect_height=expect_height,
            expect_block_hash=expect_block_hash,
        )
        proc = subprocess.run([BINARY_PATH, *args], capture_output=True, text=True, check=False)
        return proc.returncode == 0


def _strip_nones(value):
    if isinstance(value, dict):
        return {k: _strip_nones(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_strip_nones(x) for x in value]
    return value
