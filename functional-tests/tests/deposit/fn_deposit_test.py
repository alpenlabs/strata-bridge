import flexitest

from envs import BridgeNetworkEnv
from envs.base_test import StrataTestBase
from factory.bridge_operator.config_cfg import BridgeConfigParams
from rpc.types import RpcDepositStatusComplete, RpcDepositStatusInProgress
from utils.bridge import bridge_rpc_url, get_bridge_nodes_and_rpcs
from utils.deposit import (
    wait_until_deposit_status,
    wait_until_drt_recognized,
    wait_until_drts_reach_status_threshold,
    wait_until_drts_recognized,
)
from utils.dev_cli import DevCli
from utils.network import wait_until_p2p_connected
from utils.utils import (
    read_operator_key,
    snapshot_log_offsets,
    wait_until,
    wait_until_bridge_ready,
    wait_until_logs_match,
)

# Log lines the deposit and graph executors emit when they nag a peer.
NAG_LOG_MESSAGES = (
    "nagging peer for missing data",
    "executing nag duty to request missing graph peer data",
)


@flexitest.register
class BridgeDepositTest(StrataTestBase):
    """
    Test that a deposit can be made and completed successfully in a bridge network environment.

    Then broadcast multiple DRTs before stopping all operator nodes, restart all but one,
    and verify that:
    - the restarted nodes recognize the DRTs,
    - emit nags for the operator that is still down, and
    - complete the deposits once it is back while maintaining P2P connectivity.
    """

    def __init__(self, ctx: flexitest.InitContext):
        # `nag_interval_ms=1_000` keeps the wait for the post-restart nag short; the default
        # interval is 10s.
        ctx.set_env(
            BridgeNetworkEnv(
                bridge_config_params=BridgeConfigParams(nag_interval_ms=1_000),
            )
        )

    def main(self, ctx: flexitest.RunContext):
        # Number of DRTs to broadcast before restarting the operators. At least one deposit must
        # still be waiting on peer data when the operators stop, or no nag is emitted afterwards.
        CONCURRENT_DRT_COUNT = 1
        bridge_nodes, bridge_rpcs = get_bridge_nodes_and_rpcs(ctx)
        bridge_rpc = bridge_rpcs[0]

        # Test deposit
        bitcoind_service = ctx.get_service("bitcoin")
        bitcoind_props = bitcoind_service.props

        num_operators = len(bridge_nodes)
        operator_key_infos = [read_operator_key(i) for i in range(num_operators)]

        dev_cli = DevCli(bitcoind_props, operator_key_infos)

        wait_until(
            lambda: bridge_rpc.stratabridge_currentCovenant()["admission"]["status"] == "ready",
            error_msg="A fully staked network must admit deposits",
        )
        current = bridge_rpc.stratabridge_currentCovenant()
        assert current["members"] == list(range(num_operators)), (
            f"Every operator must be a member of the current covenant: {current}"
        )

        drt_txid = dev_cli.send_deposit_request(bridge_rpc_url(bridge_nodes[0]))
        self.logger.info(f"Broadcasted DRT: {drt_txid}")

        deposit_id = wait_until_drt_recognized(bridge_rpc, drt_txid)

        wait_until_deposit_status(bridge_rpc, deposit_id, RpcDepositStatusComplete)

        def reports_current_covenant_past_deposit(rpc) -> bool:
            reported = rpc.stratabridge_currentCovenant()
            return (reported["covenant"], reported["members"], reported["admission"]) == (
                current["covenant"],
                current["members"],
                current["admission"],
            ) and reported["processed_height"] > current["processed_height"]

        for idx, rpc in enumerate(bridge_rpcs):
            wait_until(
                lambda rpc=rpc: reports_current_covenant_past_deposit(rpc),
                error_msg=f"Operator {idx} must report the same ready covenant past the deposit",
            )

        self.logger.info(f"Broadcasting {CONCURRENT_DRT_COUNT} DRTs before restarting all nodes")
        drt_txids = [
            dev_cli.send_deposit_request(bridge_rpc_url(bridge_nodes[0]))
            for _ in range(CONCURRENT_DRT_COUNT)
        ]

        for drt_txid in drt_txids:
            self.logger.info(f"Broadcasted DRT: {drt_txid}")

        self.logger.info("Waiting for all DRTs to be recognized before stopping nodes")
        wait_until_drts_recognized(
            bridge_rpc,
            drt_txids,
            timeout=180,
        )

        self.logger.info("Stopping all operator nodes")
        for i in range(num_operators):
            self.logger.info(f"Stopping operator node {i}")
            bridge_nodes[i].stop()

        operator_log_offsets = snapshot_log_offsets(
            [bridge_node.props["logfile"] for bridge_node in bridge_nodes]
        )

        # The last operator stays down until a nag is observed, so the others are left waiting
        # on its data across several nag ticks.
        held_back_operator = num_operators - 1

        self.logger.info(f"Restarting all operator nodes except {held_back_operator}")
        for i in range(held_back_operator):
            self.logger.info(f"Restarting operator node {i}")
            bridge_nodes[i].start()
            wait_until_bridge_ready(bridge_rpcs[i])

        self.logger.info(
            "Waiting for restarted nodes to recognize all DRTs with enough deposits in progress"
        )

        deposit_ids = wait_until_drts_reach_status_threshold(
            bridge_rpc,
            drt_txids,
            expected_status=RpcDepositStatusInProgress,
            threshold=1,
            timeout=180,
        )

        self.logger.info("Waiting for a post-restart nag emission in operator logs")
        wait_until_logs_match(
            operator_log_offsets,
            lambda line: any(nag_log in line for nag_log in NAG_LOG_MESSAGES),
            timeout=60,
            error_msg="Timed out waiting for post-restart nag emission",
        )
        self.logger.info("Observed post-restart nag emission in operator logs")

        self.logger.info(f"Restarting operator node {held_back_operator}")
        bridge_nodes[held_back_operator].start()
        wait_until_bridge_ready(bridge_rpcs[held_back_operator])

        self.logger.info("Verifying P2P connectivity among bridge nodes before deposit")
        wait_until_p2p_connected(bridge_rpcs)

        self.logger.info("Waiting for all restarted deposits to complete")
        for deposit_id in deposit_ids:
            wait_until_deposit_status(
                bridge_rpc,
                deposit_id,
                RpcDepositStatusComplete,
                timeout=300,
            )

        self.logger.info("Verifying P2P connectivity among bridge nodes after deposits")
        wait_until_p2p_connected(bridge_rpcs)

        return True
