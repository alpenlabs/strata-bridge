import flexitest

from constants import CLAIM_CONTEST_VOUT, STAKE_VOUT
from envs import BridgeNetworkEnv
from envs.base_test import StrataTestBase
from factory.bridge_operator.config_cfg import BridgeConfigParams
from factory.bridge_operator.params_cfg import BridgeProtocolParams
from rpc.asm_types import AssignmentEntry
from rpc.types import RpcDepositStatusComplete
from utils.bridge import bridge_rpc_url, get_bridge_nodes_and_rpcs
from utils.covenant import get_current_covenant, wait_until_current_covenant
from utils.deposit import (
    make_deposit,
    wait_until_asm_deposit,
    wait_until_deposit_status,
    wait_until_drt_recognized,
    wait_until_utxo_spent,
)
from utils.dev_cli import DevCli
from utils.node_config import restart_bridge_node_with_overrides
from utils.stake import (
    assert_slash_spends_stake,
    confirmed_stake_txid_for_operator,
    wait_until_operator_slashed,
)
from utils.utils import (
    find_utxo_spender_txid,
    read_operator_key,
    wait_for_tx_confirmation,
    wait_until,
    wait_until_bridge_ready,
)
from utils.withdrawal import (
    assert_contest_shape,
    fulfill_withdrawal,
    wait_until_bridge_proof_timedout,
    wait_until_paid_out,
)

# The successor starts its deposit sequence clear of the genesis covenant's indices.
POST_SLASH_DEPOSIT_INDEX_OFFSET = 100

# Operator that posts the faulty claim and gets slashed.
CLAIMER_IDX = 1


@flexitest.register
class BridgeProofTimeoutTest(StrataTestBase):
    """
    Test that the bridge proof timeout path completes when no bridge proof is submitted.

    Steps:
    1. Complete a deposit
    2. Shut down the claimer's bridge node so it can neither fulfill nor post a bridge proof
    3. Assign the withdrawal to the claimer
    4. Post a faulty claim (no fulfillment) from the claimer via dev-cli
    5. Wait for a watchtower to contest the claim
    6. Wait for the claim phase to transition to bridge_proof_timedout
    7. Verify the claimer is slashed and its stake output is spent
    8. Verify the survivors move to a ready successor covenant without the slashed operator
    9. Verify ASM records a deposit to the successor, which is then withdrawn and paid out
    """

    def __init__(self, ctx: flexitest.InitContext):
        self.bridge_protocol_params = BridgeProtocolParams(
            contest_timelock=5,
            proof_timelock=5,
            contested_payout_timelock=15,
        )
        ctx.set_env(
            BridgeNetworkEnv(
                bridge_protocol_params=self.bridge_protocol_params,
                bridge_config_params=BridgeConfigParams(
                    allow_unsafe_timelocks=True,
                    cooperative_payout_timeout=0,
                ),
            )
        )

    def main(self, ctx: flexitest.RunContext):
        bridge_nodes, bridge_rpcs = get_bridge_nodes_and_rpcs(ctx)
        bridge_rpc = bridge_rpcs[0]
        genesis_covenant = get_current_covenant(bridge_rpc).covenant

        bitcoind_service = ctx.get_service("bitcoin")
        bitcoin_rpc = bitcoind_service.create_rpc()

        num_operators = len(bridge_nodes)
        operator_key_infos = [read_operator_key(i) for i in range(num_operators)]

        # Init ASM rpc
        asm_service = ctx.get_service("asm_rpc")
        asm_rpc = asm_service.create_rpc()

        # Send DRT and wait for deposit
        bitcoind_props = bitcoind_service.props
        dev_cli = DevCli(
            bitcoind_props,
            operator_key_infos,
            bridge_protocol_params=self.bridge_protocol_params,
        )

        bridge_rpc = bridge_rpcs[0]
        drt_txid = dev_cli.send_deposit_request(bridge_rpc_url(bridge_nodes[0]))
        self.logger.info(f"Broadcasted DRT: {drt_txid}")
        deposit_id = wait_until_drt_recognized(bridge_rpc, drt_txid)
        self.logger.info(f"DRT recognized, deposit_id: {deposit_id}")

        deposit_info = wait_until_deposit_status(bridge_rpc, deposit_id, RpcDepositStatusComplete)
        self.logger.info("Deposit completed")
        deposit_txid = deposit_info.get("status").get("deposit_txid")
        self.logger.info(f"Deposit txid: {deposit_txid}")

        claimer_stake_txid = confirmed_stake_txid_for_operator(
            bridge_rpc,
            bitcoin_rpc,
            CLAIMER_IDX,
        )
        self.logger.info(f"Recorded claimer {CLAIMER_IDX} stake txid: {claimer_stake_txid}")

        # Shut down the claimer's node so it can neither fulfill the withdrawal nor post the
        # bridge proof
        self.logger.info(f"Stopping claimer {CLAIMER_IDX}")
        bridge_nodes[CLAIMER_IDX].stop()

        survivors = [idx for idx in range(num_operators) if idx != CLAIMER_IDX]
        monitor_rpc = bridge_rpcs[survivors[0]]

        # Assign the withdrawal to the claimer so its claim is the pending withdrawal's claim
        recent_block_hash = bitcoin_rpc.proxy.getblockhash(bitcoin_rpc.proxy.getblockcount())
        ckp_l1_txn = dev_cli.send_mock_checkpoint_from_tip(
            asm_rpc,
            recent_block_hash,
            num_ol_slots=1,
            assignee_node_idx=CLAIMER_IDX,
        )
        ckp_block_hash = wait_for_tx_confirmation(bitcoin_rpc, ckp_l1_txn)
        self.logger.info(f"Checkpoint tx {ckp_l1_txn} included in block {ckp_block_hash}")

        wait_until(
            lambda: len(asm_rpc.strata_asm_getAssignments(ckp_block_hash)) > 0,
            timeout=300,
            error_msg="ASM did not produce assignment",
        )
        assignment = AssignmentEntry.from_dict(asm_rpc.strata_asm_getAssignments(ckp_block_hash)[0])
        assert (assignment.deposit_entry.deposit_idx, assignment.current_assignee) == (
            deposit_id,
            CLAIMER_IDX,
        ), f"expected deposit {deposit_id} to be assigned to claimer {CLAIMER_IDX}: {assignment}"

        # Post a faulty claim: the claimer is down, so fetch its graph data from a survivor
        proxy_node = bridge_nodes[survivors[0]]
        claim_txid = dev_cli.send_claim(
            deposit_idx=deposit_id,
            operator_idx=CLAIMER_IDX,
            bridge_node_url=f"http://127.0.0.1:{proxy_node.props['rpc_port']}",
            seed=read_operator_key(CLAIMER_IDX).SEED,
        )
        claim_block_hash = wait_for_tx_confirmation(bitcoin_rpc, claim_txid, timeout=300)
        self.logger.info(f"Faulty claim tx {claim_txid} confirmed in block {claim_block_hash}")

        # A watchtower contests the faulty claim on its own
        wait_until_utxo_spent(bitcoin_rpc, claim_txid, vout=CLAIM_CONTEST_VOUT, timeout=300)
        contest_txid = assert_contest_shape(bitcoin_rpc, claim_txid, num_operators - 1)
        contest_block_hash = wait_for_tx_confirmation(
            bitcoin_rpc,
            contest_txid,
            timeout=300,
        )
        self.logger.info(f"Contest tx {contest_txid} confirmed in block {contest_block_hash}")

        # Wait for the contest-proof connector (vout 0) to be spent.
        # The claimer is shut down, so only the proof-timeout tx can spend it.
        wait_until_utxo_spent(bitcoin_rpc, contest_txid, vout=0, timeout=600)
        self.logger.info("Contest-proof connector spent (bridge proof timed out)")
        timeout_txid = find_utxo_spender_txid(bitcoin_rpc, contest_txid, vout=0)
        phase = wait_until_bridge_proof_timedout(monitor_rpc, deposit_id)
        assert (phase.contest_txid, phase.bridge_proof_timeout_txid) == (
            contest_txid,
            timeout_txid,
        ), f"expected contest {contest_txid} and timeout {timeout_txid}, got {phase}"
        self.logger.info("Claim phase reached bridge_proof_timedout")

        slashed_stake = wait_until_operator_slashed(monitor_rpc, CLAIMER_IDX)
        assert slashed_stake.slash_txid is not None, (
            f"claimer {CLAIMER_IDX} is slashed without a slash txid: {slashed_stake}"
        )
        assert_slash_spends_stake(bitcoin_rpc, claimer_stake_txid, slashed_stake.slash_txid)
        self.logger.info(
            "Claimer %s slashed by tx %s, spending stake output %s:%s",
            CLAIMER_IDX,
            slashed_stake.slash_txid,
            claimer_stake_txid,
            STAKE_VOUT,
        )

        successor = wait_until_current_covenant([bridge_rpcs[idx] for idx in survivors], survivors)
        assert successor.activation_height == genesis_covenant.activation_height, (
            f"a slash must keep the covenant's activation height: {successor} after "
            f"{genesis_covenant}"
        )
        assert successor.aggregate_pubkey != genesis_covenant.aggregate_pubkey, (
            f"a slash must change the covenant's aggregate key: {successor} after "
            f"{genesis_covenant}"
        )
        self.logger.info(
            f"Survivors {survivors} moved to ready successor covenant {successor} after the slash"
        )

        # The slash itself needs no restart; this one only loads the successor's fresh offset.
        survivor_rpcs = [bridge_rpcs[idx] for idx in survivors]
        for idx in survivors:
            restart_bridge_node_with_overrides(
                bridge_nodes[idx],
                config_overrides={},
                params_overrides={
                    "protocol": {"deposit_index_offset": POST_SLASH_DEPOSIT_INDEX_OFFSET}
                },
            )
            wait_until_bridge_ready(bridge_rpcs[idx])
        restored = wait_until_current_covenant(survivor_rpcs, survivors)
        assert restored == successor, (
            f"the slash must survive a restart: {restored} after {successor}"
        )

        post_slash_deposit_idx = POST_SLASH_DEPOSIT_INDEX_OFFSET
        post_slash_deposit_txid = make_deposit(
            dev_cli,
            bridge_rpc_url(bridge_nodes[survivors[0]]),
            survivor_rpcs,
            post_slash_deposit_idx,
        )
        wait_until_asm_deposit(asm_rpc, bitcoin_rpc, post_slash_deposit_idx)

        assignee = survivors[0]
        fulfill_withdrawal(
            dev_cli,
            asm_rpc,
            bitcoin_rpc,
            bridge_rpcs[assignee],
            post_slash_deposit_idx,
            assignee,
            genesis_covenant.activation_height,
        )
        wait_until_paid_out(
            bitcoin_rpc,
            post_slash_deposit_txid,
            post_slash_deposit_idx,
            assignee,
            operator_key_infos[assignee].GENERAL_WALLET,
        )

        return True
