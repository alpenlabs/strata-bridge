import time

import flexitest

from constants import CONTEST_WATCHTOWER_0_VOUT, COUNTERPROOF_ACK_NACK_VOUT
from envs import BridgeNetworkEnv
from envs.base_test import StrataTestBase
from factory.bridge_operator.config_cfg import BridgeConfigParams
from factory.bridge_operator.params_cfg import BridgeProtocolParams
from rpc.types import RpcDepositStatusComplete
from utils.bridge import bridge_rpc_url, get_bridge_nodes_and_rpcs
from utils.deposit import (
    wait_until_deposit_status,
    wait_until_deposit_utxo_spent,
    wait_until_drts_recognized,
    wait_until_utxo_spent,
)
from utils.dev_cli import DevCli
from utils.utils import (
    find_utxo_spender_txid,
    read_operator_key,
    snapshot_log_offsets,
    wait_for_tx_confirmation,
    wait_until,
    wait_until_bridge_ready,
    wait_until_logs_match,
)
from utils.withdrawal import (
    wait_until_claim_posted,
)

EVALUATION_ACCEPTED = "evaluator disputed withdrawal, evaluating tables"
NACK_PUBLISHED = "publishing counterproof nack transaction"
SECRET_REUSED = "reusing fault secret extracted by an earlier evaluation"
EVALUATION_AWAITED = "mosaic evaluation already in progress; waiting for it to finish"


def count_since(log_path: str, offsets: dict[str, int], needle: str) -> int:
    with open(log_path, encoding="utf-8", errors="ignore") as f:
        f.seek(offsets[log_path])
        return sum(needle in line for line in f)


@flexitest.register
class CounterproofNackAfterRestartTest(StrataTestBase):
    """
    Test that the claimant still NACKs when it restarts after mosaic accepted the evaluation
    of a counterproof but before the NACK was published.

    The restarted node finds the tableset already in evaluation or consumed, signs the NACK
    with the fault secret that evaluation extracts, and the contested payout sweeps the deposit.

    Deposit index 1 is contested: its game index 2 is even, which is what lets the native-mode
    circuit reveal the fault secret (see `fn_publish_counterproof_nack.py`).

    Steps:
    1. Complete two deposits, assign both withdrawals and contest the claim on deposit 1
    2. Stop the claimant while its mosaic has accepted an evaluation it has not yet NACKed
    3. Restart it and wait for it to reuse that evaluation instead of starting a new one
    4. Verify every counterproof is NACKed and the deposit UTXO is swept
    """

    def __init__(self, ctx: flexitest.InitContext):
        self.bridge_protocol_params = BridgeProtocolParams(
            contest_timelock=5,
            bridge_proof_predicate="NeverAccept",
        )
        ctx.set_env(
            BridgeNetworkEnv(
                bridge_protocol_params=self.bridge_protocol_params,
                bridge_config_params=BridgeConfigParams(cooperative_payout_timeout=0),
            )
        )

    def main(self, ctx: flexitest.RunContext):
        bridge_nodes, bridge_rpcs = get_bridge_nodes_and_rpcs(ctx)
        bridge_rpc = bridge_rpcs[0]
        bitcoind_service = ctx.get_service("bitcoin")
        bitcoin_rpc = bitcoind_service.create_rpc()
        asm_rpc = ctx.get_service("asm_rpc").create_rpc()

        num_operators = len(bridge_nodes)
        operator_key_infos = [read_operator_key(i) for i in range(num_operators)]
        dev_cli = DevCli(
            bitcoind_service.props,
            operator_key_infos,
            bridge_protocol_params=self.bridge_protocol_params,
        )
        contested_deposit_idx = 1

        drt_txids = [
            dev_cli.send_deposit_request(bridge_rpc_url(bridge_nodes[0])) for _ in range(2)
        ]
        deposit_ids = wait_until_drts_recognized(bridge_rpc, drt_txids)
        contested_deposit_txid = None
        for deposit_id in sorted(deposit_ids):
            deposit_info = wait_until_deposit_status(
                bridge_rpc, deposit_id, RpcDepositStatusComplete
            )
            if deposit_id == contested_deposit_idx:
                contested_deposit_txid = deposit_info.get("status").get("deposit_txid")
        assert contested_deposit_txid is not None, "contested deposit did not complete"

        tip_hash = bitcoin_rpc.proxy.getblockhash(bitcoin_rpc.proxy.getblockcount())
        ckp_txid = dev_cli.send_mock_checkpoint_from_tip(
            asm_rpc, tip_hash, num_ol_slots=1, num_withdrawals=2
        )
        ckp_block_hash = wait_for_tx_confirmation(bitcoin_rpc, ckp_txid)
        wait_until(
            lambda: len(asm_rpc.strata_asm_getAssignments(ckp_block_hash)) >= 2,
            timeout=300,
            error_msg="ASM did not produce assignments",
        )

        active_claim = wait_until_claim_posted(bridge_rpc, contested_deposit_idx)
        claimant = active_claim.assigned_operator
        wait_for_tx_confirmation(bitcoin_rpc, active_claim.claim_txid, timeout=300)

        contester = (claimant + 1) % num_operators
        contest_txid = dev_cli.send_contest(
            deposit_idx=contested_deposit_idx,
            operator_idx=claimant,
            bridge_node_url=bridge_rpc_url(bridge_nodes[contester]),
            contester_node_idx=contester,
            seed=read_operator_key(contester).SEED,
        )
        wait_for_tx_confirmation(bitcoin_rpc, contest_txid, timeout=300)
        self.logger.info(f"Operator {contester} contested claimant {claimant}: {contest_txid}")

        claimant_node = bridge_nodes[claimant]
        claimant_rpc = bridge_rpcs[claimant]
        bridge_log = claimant_node.props["logfile"]
        mosaic_log = ctx.get_service(f"mosaic_{claimant}").props["logfile"]
        offsets = snapshot_log_offsets([bridge_log, mosaic_log])

        # Each counterproof is evaluated and NACKed in turn, so stop while one evaluation is
        # accepted and its NACK is not yet published.
        wait_until(
            lambda: count_since(mosaic_log, offsets, EVALUATION_ACCEPTED)
            > count_since(bridge_log, offsets, NACK_PUBLISHED),
            timeout=600,
            step=0.1,
            error_msg="claimant's mosaic never accepted an evaluation",
        )
        claimant_node.stop()
        evaluations = count_since(mosaic_log, offsets, EVALUATION_ACCEPTED)
        nacks = count_since(bridge_log, offsets, NACK_PUBLISHED)
        assert evaluations > nacks, (
            f"claimant NACKed all {nacks} accepted evaluations before it was stopped"
        )
        self.logger.info(f"Claimant stopped with {evaluations} evaluations and {nacks} NACKs")

        time.sleep(5)  # ports need to be released before restarting
        restart_offsets = snapshot_log_offsets([bridge_log])
        claimant_node.start()
        wait_until_bridge_ready(claimant_rpc)
        wait_until_logs_match(
            restart_offsets,
            lambda line: SECRET_REUSED in line or EVALUATION_AWAITED in line,
            timeout=300,
            error_msg="restarted claimant did not reuse the accepted evaluation",
        )

        for slot in range(num_operators - 1):
            wait_until_utxo_spent(
                bitcoin_rpc, contest_txid, CONTEST_WATCHTOWER_0_VOUT + slot, timeout=300
            )
            counterproof_txid = find_utxo_spender_txid(
                bitcoin_rpc, contest_txid, CONTEST_WATCHTOWER_0_VOUT + slot
            )
            wait_until_utxo_spent(
                bitcoin_rpc, counterproof_txid, COUNTERPROOF_ACK_NACK_VOUT, timeout=300
            )

        # Only the contested payout, which needs every NACK, sweeps the deposit.
        wait_until_deposit_utxo_spent(bitcoin_rpc, contested_deposit_txid, timeout=450)
        self.logger.info("Deposit swept after the restarted claimant NACKed")

        return True
