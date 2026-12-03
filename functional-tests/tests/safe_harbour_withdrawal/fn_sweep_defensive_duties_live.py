"""
Safe-Harbour Defense Test: contest and slash stay live (hard bridge upgrade)

An operator that stalls the sweep (here: offline) can still fire its
pre-signed claim path, so the defensive duties are the only funds defense
under safe harbour and must never be suppressed:

1. The claimer goes down and the safe harbour activates. The sweep stalls
   (N-of-N without the claimer).
2. A faulty claim (no fulfillment) is posted from the claimer; a watchtower
   contests it; the bridge proof times out; the claimer is slashed, its stake
   output spent — all with safe harbour active.
3. Once the claimer restarts, the stalled sweep completes to the frozen
   safe-harbour address: the funds never leave through the claim path.

Mirrors the bridge-proof-timeout slashing flow with activation inserted before
the claim.
"""

import flexitest

from constants import CLAIM_CONTEST_VOUT
from envs import BridgeNetworkEnv
from envs.base_test import StrataTestBase
from factory.bridge_operator.config_cfg import BridgeConfigParams
from factory.bridge_operator.params_cfg import BridgeProtocolParams
from rpc.types import RpcDepositStatusComplete
from utils.bridge import bridge_rpc_url, get_bridge_nodes_and_rpcs
from utils.deposit import (
    wait_until_deposit_status,
    wait_until_drt_recognized,
    wait_until_utxo_spent,
)
from utils.dev_cli import DevCli
from utils.safe_harbour import (
    activate_safe_harbour,
    assert_sweep_tx,
    wait_until_deposit_swept,
)
from utils.stake import (
    assert_slash_spends_stake,
    confirmed_stake_txid_for_operator,
    wait_until_operator_slashed,
)
from utils.utils import read_operator_key, wait_for_tx_confirmation
from utils.withdrawal import assert_contest_shape

# Operator that posts the faulty claim and gets slashed.
CLAIMER_IDX = 1


@flexitest.register
class SafeHarbourDefensiveDutiesLiveTest(StrataTestBase):
    """Contest and slash must proceed under safe harbour; the sweep collects the deposit."""

    def __init__(self, ctx: flexitest.InitContext):
        # Short game timelocks so the contest/timeout/slash ladder fits the test budget.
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
                ),
            )
        )

    def main(self, ctx: flexitest.RunContext):
        bridge_nodes, bridge_rpcs = get_bridge_nodes_and_rpcs(ctx)
        bridge_rpc = bridge_rpcs[0]

        bitcoind_service = ctx.get_service("bitcoin")
        bitcoin_rpc = bitcoind_service.create_rpc()

        num_operators = len(bridge_nodes)
        operator_key_infos = [read_operator_key(i) for i in range(num_operators)]
        dev_cli = DevCli(
            bitcoind_service.props,
            operator_key_infos,
            bridge_protocol_params=self.bridge_protocol_params,
        )

        # --- One completed deposit ---
        drt_txid = dev_cli.send_deposit_request(bridge_rpc_url(bridge_nodes[0]))
        self.logger.info(f"Broadcasted DRT: {drt_txid}")
        deposit_id = wait_until_drt_recognized(bridge_rpc, drt_txid)
        deposit_info = wait_until_deposit_status(bridge_rpc, deposit_id, RpcDepositStatusComplete)
        deposit_txid = deposit_info.get("status").get("deposit_txid")

        claimer_stake_txid = confirmed_stake_txid_for_operator(bridge_rpc, bitcoin_rpc, CLAIMER_IDX)

        # --- The claimer goes mute (stalling the sweep), then the safe harbour activates ---
        self.logger.info(f"Stopping claimer {CLAIMER_IDX}; its pre-signed claim path stays live")
        bridge_nodes[CLAIMER_IDX].stop()

        live_indices = [idx for idx in range(num_operators) if idx != CLAIMER_IDX]
        activate_safe_harbour(ctx, [bridge_rpcs[idx] for idx in live_indices])

        # --- The defensive ladder proceeds under safe harbour: claim, contest, timeout, slash ---
        # The claimer is down, so fetch its graph data from a live operator.
        proxy_node = bridge_nodes[live_indices[0]]
        claim_txid = dev_cli.send_claim(
            deposit_idx=deposit_id,
            operator_idx=CLAIMER_IDX,
            bridge_node_url=f"http://127.0.0.1:{proxy_node.props['rpc_port']}",
            seed=read_operator_key(CLAIMER_IDX).SEED,
        )
        wait_for_tx_confirmation(bitcoin_rpc, claim_txid, timeout=300)
        self.logger.info(f"Faulty claim {claim_txid} by operator {CLAIMER_IDX} confirmed")

        wait_until_utxo_spent(bitcoin_rpc, claim_txid, vout=CLAIM_CONTEST_VOUT, timeout=300)
        contest_txid = assert_contest_shape(bitcoin_rpc, claim_txid, num_operators - 1)
        wait_for_tx_confirmation(bitcoin_rpc, contest_txid, timeout=300)
        self.logger.info(f"Contest {contest_txid} confirmed under safe harbour")

        # Only the proof-timeout tx can spend the contest-proof connector (claimer is down).
        wait_until_utxo_spent(bitcoin_rpc, contest_txid, vout=0, timeout=600)
        self.logger.info("Proof-timeout tx spent the contest-proof connector")

        # The slash fires only after the graphs process the proof timeout.
        monitor_rpc = bridge_rpcs[live_indices[0]]
        slashed_stake = wait_until_operator_slashed(monitor_rpc, CLAIMER_IDX)
        assert slashed_stake.slash_txid is not None, (
            f"claimer {CLAIMER_IDX} is slashed without a slash txid: {slashed_stake}"
        )
        assert_slash_spends_stake(bitcoin_rpc, claimer_stake_txid, slashed_stake.slash_txid)
        self.logger.info(f"Claimer {CLAIMER_IDX} slashed by {slashed_stake.slash_txid}")

        # --- The stalled sweep completes once the claimer returns ---
        self.logger.info(f"Restarting claimer {CLAIMER_IDX}")
        bridge_nodes[CLAIMER_IDX].start()

        sweep_tx = wait_until_deposit_swept(bitcoin_rpc, deposit_txid, timeout=600)
        self.logger.info(f"Deposit {deposit_txid} swept by {sweep_tx['txid']}")
        assert_sweep_tx(
            sweep_tx,
            deposit_txid,
            self.bridge_protocol_params.deposit_amount,
            self.bridge_protocol_params.sweep_fee_rate,
        )

        return True
