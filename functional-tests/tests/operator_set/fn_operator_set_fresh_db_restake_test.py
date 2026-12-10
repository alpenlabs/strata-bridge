from pathlib import Path
from typing import cast

import flexitest
import toml

from envs import AsmEnvConfig, OperatorSetChangeEnv, StrataLiveEnv
from envs.base_test import StrataTestBase
from factory.bridge_operator import init_database
from factory.bridge_operator.params_cfg import BridgeProtocolParams
from utils.covenant import wait_until_current_covenant
from utils.dev_cli import DevCli
from utils.network import wait_until_p2p_connected
from utils.operator_set import (
    OperatorSetUpdate,
    include_operator_set_updates,
    restart_with_operator_schedule,
    scheduled_operator,
    write_operator_schedule,
)
from utils.utils import (
    find_block_txs_paying_to_address,
    find_mempool_txs_paying_to_address,
    read_all_operator_keys,
    wait_until,
    wait_until_bridge_ready,
)

GENESIS_MEMBERS = [0, 1, 2]
LEAVING_OPERATOR = 1

# Offline across the removal, then back on a clean database.
RETURNING_OPERATOR = 2

# Blocks between an admin operator set update's inclusion and its activation.
OPERATOR_UPDATE_DEPTH = 10


def use_clean_database(node) -> None:
    """Point `node` at a newly initialized database, as a node redeployed without its state."""
    config_path = Path(node.props["config_path"])
    config = toml.load(config_path)
    config["db"]["root_directory"] = f"{config['db']['root_directory']}-clean"
    config_path.write_text(toml.dumps(config))
    init_database(str(config_path), node.env)


@flexitest.register
class OperatorSetFreshDbRestakeTest(StrataTestBase):
    """
    Exercise a member that returns on a clean database after its covenant was superseded.

    Verifies that:
    - a member offline across an admin removal replays from genesis on a clean database once
      the removal is buried,
    - it funds a stake only for the successor covenant, not again for the genesis covenant it
      replays through, and
    - the successor covenant becomes ready with it.
    """

    def __init__(self, ctx: flexitest.InitContext):
        ctx.set_env(
            OperatorSetChangeEnv(
                num_operators=len(GENESIS_MEMBERS),
                asm_config=AsmEnvConfig(operator_update_confirmation_depth=OPERATOR_UPDATE_DEPTH),
            )
        )

    def main(self, ctx: flexitest.RunContext):
        operator_keys = read_all_operator_keys()
        nodes = {idx: ctx.get_service(f"bridge_node_{idx}") for idx in GENESIS_MEMBERS}
        # `Service` is the static type; concrete bridge-node services attach `create_rpc`.
        rpcs = {idx: node.create_rpc() for idx, node in nodes.items()}  # ty: ignore[possibly-missing-attribute]
        live_env = cast(StrataLiveEnv, ctx.env)
        bitcoin = ctx.get_service("bitcoin")
        bitcoin_rpc = bitcoin.create_rpc()
        mining_address = bitcoin_rpc.proxy.getnewaddress()
        dev_cli = DevCli(bitcoin.props, operator_keys)

        def member_rpcs(members: list[int]) -> list:
            return [rpcs[idx] for idx in members]

        self.logger.info("Genesis: every genesis member stakes")
        wait_until_p2p_connected(member_rpcs(GENESIS_MEMBERS))
        genesis_covenant = wait_until_current_covenant(
            member_rpcs(GENESIS_MEMBERS), GENESIS_MEMBERS
        )
        genesis_height = genesis_covenant.activation_height

        self.logger.info(
            f"Removal: operator {LEAVING_OPERATOR} leaves while operator {RETURNING_OPERATOR} "
            "is offline"
        )
        successor_members = [idx for idx in GENESIS_MEMBERS if idx != LEAVING_OPERATOR]
        # No node may process the activation block before it restarts on the edited schedule.
        with live_env.mining_paused(bitcoin_rpc, mining_address):
            removal_height = include_operator_set_updates(
                dev_cli,
                bitcoin_rpc,
                mining_address,
                [OperatorSetUpdate(seqno=1, remove_indices=[LEAVING_OPERATOR])],
                OPERATOR_UPDATE_DEPTH,
            )
            schedule = [
                scheduled_operator(
                    idx,
                    genesis_height,
                    removal_height if idx == LEAVING_OPERATOR else None,
                )
                for idx in GENESIS_MEMBERS
            ]
            restart_with_operator_schedule(nodes, schedule, offline=[RETURNING_OPERATOR])

        # The returning operator must find the genesis covenant already superseded on chain.
        buried_removal_height = removal_height + BridgeProtocolParams().bury_depth
        wait_until(
            lambda: bitcoin_rpc.proxy.getblockcount() >= buried_removal_height,
            timeout=300,
            error_msg=f"the chain must reach height {buried_removal_height}",
        )

        self.logger.info(f"Return: operator {RETURNING_OPERATOR} restarts on a clean database")
        returning = nodes[RETURNING_OPERATOR]
        write_operator_schedule(returning, nodes, schedule)
        use_clean_database(returning)
        restart_height = bitcoin_rpc.proxy.getblockcount()
        returning.start()
        wait_until_bridge_ready(rpcs[RETURNING_OPERATOR])

        wait_until_current_covenant(
            member_rpcs(successor_members),
            successor_members,
            activation_height=removal_height,
        )

        reserved_address = returning.props["reserved_wallet_address"]
        fundings = find_block_txs_paying_to_address(
            bitcoin_rpc, reserved_address, restart_height + 1
        ) + find_mempool_txs_paying_to_address(bitcoin_rpc, reserved_address)
        assert len(fundings) == 1, (
            f"operator {RETURNING_OPERATOR} must fund one stake, for the successor covenant, "
            f"after returning on a clean database; its reserved wallet {reserved_address} "
            f"received {fundings}"
        )

        return True
