import time
from typing import cast

import flexitest

from constants import BLOCK_GENERATION_INTERVAL_SECS
from envs import AsmEnvConfig, BitcoinEnvConfig, OperatorSetChangeEnv, StrataLiveEnv
from envs.base_test import StrataTestBase
from factory.bridge_operator.config_cfg import BridgeConfigParams
from factory.bridge_operator.params_cfg import BridgeProtocolParams
from rpc.types import RpcCovenantId, RpcStakeStateLabel
from utils.bridge import bridge_rpc_url
from utils.covenant import mine_until_processed, wait_until_current_covenant
from utils.deposit import make_deposit, wait_until_asm_deposit
from utils.dev_cli import DevCli
from utils.network import wait_until_p2p_connected
from utils.operator_set import (
    OperatorSetUpdate,
    include_operator_set_updates,
    restart_with_operator_schedule,
    scheduled_operator,
    write_operator_schedule,
)
from utils.stake import get_operator_stake_status, get_stake_status
from utils.utils import (
    read_all_operator_keys,
    snapshot_log_offsets,
    wait_for_tx_confirmation,
    wait_until,
    wait_until_logs_match,
)
from utils.wallet_store import wait_until_exited
from utils.withdrawal import (
    fulfill_withdrawal,
    tx_inputs,
    wait_until_active_valid_claim,
    wait_until_paid_out,
)

GENESIS_MEMBERS = [0, 1, 2]
JOINING_OPERATOR = 3
LEAVING_OPERATOR = 1

# Blocks between an admin operator set update's inclusion and its activation, long enough for
# the joining operator's stakes and a deposit to confirm while its registration is pending.
OPERATOR_UPDATE_DEPTH = 60

# Successor covenants start their deposit sequences clear of every earlier covenant's indices.
ADDITION_DEPOSIT_INDEX_OFFSET = 100
REMOVAL_DEPOSIT_INDEX_OFFSET = 200


@flexitest.register
class OperatorSetChangesTest(StrataTestBase):
    """
    Exercise admin-enacted operator set changes end to end on one network.

    Verifies that:
    - the genesis covenant admits a deposit that ASM records,
    - a planned addition activates at the ASM-enacted height after a coordinated restart on
      edited params,
    - every member of the successor covenant, the joining operator included, confirms its stake
      for it before it activates,
    - the joining operator takes no part in deposits made before it joined, including one made
      while its registration is pending,
    - after the addition, ASM records a deposit from the successor's own offset, and the genesis
      deposit is withdrawn and paid out while the joined operator keeps running,
    - a node refuses to start on params that rewrite or drop a historical registration,
    - a planned removal deactivates its registration at the ASM-enacted height, after which the
      leaving operator takes no part in new deposits,
    - after the removal, ASM records a deposit from the successor's own offset,
    - the removed operator unstakes from a covenant it belonged to some blocks after its removal
      activates, without changing the current covenant, and
    - the joined operator then withdraws a deposit made after it joined, which the removed
      operator co-signed, and is reimbursed through its own claim.
    """

    def __init__(self, ctx: flexitest.InitContext):
        ctx.set_env(
            OperatorSetChangeEnv(
                num_operators=len(GENESIS_MEMBERS) + 1,
                # Assignees claim right after fulfilling instead of first trying a cooperative
                # payout.
                bridge_config_params=BridgeConfigParams(cooperative_payout_timeout=0),
                asm_config=AsmEnvConfig(operator_update_confirmation_depth=OPERATOR_UPDATE_DEPTH),
            )
        )

    def main(self, ctx: flexitest.RunContext):
        operator_keys = read_all_operator_keys()
        nodes = {
            idx: ctx.get_service(f"bridge_node_{idx}")
            for idx in GENESIS_MEMBERS + [JOINING_OPERATOR]
        }
        # `Service` is the static type; concrete bridge-node services attach `create_rpc`.
        rpcs = {idx: node.create_rpc() for idx, node in nodes.items()}  # ty: ignore[possibly-missing-attribute]
        live_env = cast(StrataLiveEnv, ctx.env)
        bitcoin = ctx.get_service("bitcoin")
        self.bitcoin_rpc = bitcoin.create_rpc()
        self.asm_rpc = ctx.get_service("asm_rpc").create_rpc()
        mining_address = self.bitcoin_rpc.proxy.getnewaddress()
        dev_cli = DevCli(bitcoin.props, operator_keys)

        def include_update(update: OperatorSetUpdate) -> int:
            return include_operator_set_updates(
                dev_cli, self.bitcoin_rpc, mining_address, [update], OPERATOR_UPDATE_DEPTH
            )

        def member_rpcs(members: list[int]) -> list:
            return [rpcs[idx] for idx in members]

        self.logger.info("Genesis: the genesis members admit a deposit")
        wait_until_p2p_connected(member_rpcs(GENESIS_MEMBERS))
        genesis_covenant = wait_until_current_covenant(
            member_rpcs(GENESIS_MEMBERS), GENESIS_MEMBERS
        )
        genesis_height = genesis_covenant.activation_height
        genesis_deposit_idx = 0
        genesis_deposit_txid = self._deposit(
            dev_cli, nodes[0], member_rpcs(GENESIS_MEMBERS), genesis_deposit_idx
        )

        self.logger.info(f"Planned addition: operator {JOINING_OPERATOR} joins")
        addition_members = GENESIS_MEMBERS + [JOINING_OPERATOR]
        # No node may process the activation block before it restarts on the edited schedule.
        with live_env.mining_paused(self.bitcoin_rpc, mining_address):
            addition_height = include_update(
                OperatorSetUpdate(seqno=1, add_keys=[operator_keys[JOINING_OPERATOR].MUSIG2_KEY])
            )
            addition_schedule = [scheduled_operator(idx, genesis_height) for idx in GENESIS_MEMBERS]
            addition_schedule.append(scheduled_operator(JOINING_OPERATOR, addition_height))
            restart_with_operator_schedule(
                nodes, addition_schedule, deposit_index_offset=ADDITION_DEPOSIT_INDEX_OFFSET
            )
            # Restarted nodes publish stakes only once they process the blocks buried at startup.
            mine_until_processed(
                self.bitcoin_rpc,
                mining_address,
                list(rpcs.values()),
                self.bitcoin_rpc.proxy.getblockcount() - BridgeProtocolParams().bury_depth,
            )
        # Until the addition activates, blocks are mined only for pending transactions, so the
        # pending-registration checks below finish well before the activation height.
        live_env.start_miner(
            self.bitcoin_rpc,
            BLOCK_GENERATION_INTERVAL_SECS,
            mining_address,
            mine_on_demand=True,
            trailing_blocks=BitcoinEnvConfig().mine_on_demand_trailing_blocks,
        )
        wait_until_p2p_connected(member_rpcs(addition_members))

        self.logger.info(
            f"Pending addition: every member, operator {JOINING_OPERATOR} included, stakes for "
            "the successor covenant before it activates"
        )
        for idx in addition_members:
            self._wait_until_staked_for(rpcs[idx], addition_members)
        self._assert_before(addition_height, "the successor covenant's stakes confirm")

        self.logger.info(
            f"Pending addition: the genesis members admit a deposit operator {JOINING_OPERATOR} "
            "takes no part in"
        )
        pending_deposit_idx = genesis_deposit_idx + 1
        pending_deposit_txid = self._deposit(
            dev_cli, nodes[0], member_rpcs(GENESIS_MEMBERS), pending_deposit_idx
        )
        self._assert_before(addition_height, f"ASM records deposit {pending_deposit_idx}")
        live_env.start_miner(self.bitcoin_rpc, BLOCK_GENERATION_INTERVAL_SECS, mining_address)

        addition_covenant = wait_until_current_covenant(
            member_rpcs(addition_members), addition_members, activation_height=addition_height
        )
        for deposit_idx in (genesis_deposit_idx, pending_deposit_idx):
            assert deposit_idx not in rpcs[JOINING_OPERATOR].stratabridge_depositIndices(), (
                f"operator {JOINING_OPERATOR} must take no part in deposit {deposit_idx}, made "
                "before it joined"
            )
        addition_deposit_idx = ADDITION_DEPOSIT_INDEX_OFFSET
        addition_deposit_txid = self._deposit(
            dev_cli, nodes[0], member_rpcs(addition_members), addition_deposit_idx
        )

        self.logger.info("Withdrawal after the addition: the genesis deposit pays out")
        # ASM assigns the oldest unassigned deposit, the genesis one; operator 0 is one of its
        # active members.
        genesis_assignee = GENESIS_MEMBERS[0]
        fulfill_withdrawal(
            dev_cli,
            self.asm_rpc,
            self.bitcoin_rpc,
            rpcs[genesis_assignee],
            genesis_deposit_idx,
            genesis_assignee,
            genesis_height,
        )
        wait_until_paid_out(
            self.bitcoin_rpc,
            genesis_deposit_txid,
            genesis_deposit_idx,
            genesis_assignee,
            operator_keys[genesis_assignee].GENERAL_WALLET,
        )
        assert nodes[JOINING_OPERATOR].check_status(), (
            f"operator {JOINING_OPERATOR} must keep running through the withdrawal of deposit "
            f"{genesis_deposit_idx}, which it never took part in"
        )

        self.logger.info(
            "Withdrawal after the addition: the deposit made while it was pending pays out"
        )
        # The next oldest unassigned deposit; operator 2 is one of its active members.
        pending_assignee = GENESIS_MEMBERS[2]
        fulfill_withdrawal(
            dev_cli,
            self.asm_rpc,
            self.bitcoin_rpc,
            rpcs[pending_assignee],
            pending_deposit_idx,
            pending_assignee,
            genesis_height,
        )
        wait_until_paid_out(
            self.bitcoin_rpc,
            pending_deposit_txid,
            pending_deposit_idx,
            pending_assignee,
            operator_keys[pending_assignee].GENERAL_WALLET,
        )

        self.logger.info("Restart rejection: a node refuses a rewritten historical registration")
        rewritten_schedule = addition_schedule[:-1] + [
            scheduled_operator(JOINING_OPERATOR, addition_height + 1)
        ]
        self._assert_restart_rejected(nodes, nodes[0], rewritten_schedule, JOINING_OPERATOR)

        self.logger.info("Restart rejection: a node refuses a dropped historical registration")
        self._assert_restart_rejected(nodes, nodes[0], addition_schedule[:-1], JOINING_OPERATOR)

        self.logger.info(f"Planned removal: operator {LEAVING_OPERATOR} leaves")
        removal_members = [idx for idx in addition_members if idx != LEAVING_OPERATOR]
        # No node may process the activation block before it restarts on the edited schedule.
        with live_env.mining_paused(self.bitcoin_rpc, mining_address):
            removal_height = include_update(
                OperatorSetUpdate(seqno=2, remove_indices=[LEAVING_OPERATOR])
            )
            removal_schedule = [
                scheduled_operator(
                    registration.index,
                    registration.activation_height,
                    removal_height if registration.index == LEAVING_OPERATOR else None,
                )
                for registration in addition_schedule
            ]
            restart_with_operator_schedule(
                nodes, removal_schedule, deposit_index_offset=REMOVAL_DEPOSIT_INDEX_OFFSET
            )
        wait_until_p2p_connected(member_rpcs(addition_members))
        removal_covenant = wait_until_current_covenant(
            member_rpcs(removal_members), removal_members, activation_height=removal_height
        )
        removal_deposit_idx = REMOVAL_DEPOSIT_INDEX_OFFSET
        self._deposit(dev_cli, nodes[0], member_rpcs(removal_members), removal_deposit_idx)
        assert removal_deposit_idx not in rpcs[LEAVING_OPERATOR].stratabridge_depositIndices(), (
            f"operator {LEAVING_OPERATOR} must take no part in deposit {removal_deposit_idx}, "
            "made after it left"
        )

        self.logger.info(
            f"Unstaking after the removal: operator {LEAVING_OPERATOR} unstakes from the covenant "
            "it left"
        )
        intent_txid = dev_cli.send_unstaking_intent(
            LEAVING_OPERATOR,
            bridge_rpc_url(nodes[LEAVING_OPERATOR]),
            operator_keys[LEAVING_OPERATOR].SEED,
            covenant=addition_covenant,
        )
        intent_block_hash = wait_for_tx_confirmation(self.bitcoin_rpc, intent_txid)
        intent_height = self.bitcoin_rpc.proxy.getblockheader(intent_block_hash)["height"]
        assert intent_height > removal_height, (
            f"operator {LEAVING_OPERATOR}'s unstaking intent must confirm after its removal "
            f"activates at {removal_height}, confirmed at {intent_height}"
        )
        for idx in removal_members:
            self._wait_until_stake_state(
                rpcs[idx],
                LEAVING_OPERATOR,
                addition_covenant,
                RpcStakeStateLabel.PREIMAGE_REVEALED,
            )
        unstaked_covenant = wait_until_current_covenant(
            member_rpcs(removal_members), removal_members, activation_height=removal_height
        )
        assert unstaked_covenant == removal_covenant, (
            f"operator {LEAVING_OPERATOR}'s unstaking after its removal must not change the "
            f"current covenant: {unstaked_covenant} after {removal_covenant}"
        )

        self.logger.info(
            f"Withdrawal after the removal: operator {JOINING_OPERATOR} claims its deposit"
        )
        # ASM assigns the oldest unassigned deposit: the first one made after operator 3 joined.
        fulfill_withdrawal(
            dev_cli,
            self.asm_rpc,
            self.bitcoin_rpc,
            rpcs[JOINING_OPERATOR],
            addition_deposit_idx,
            JOINING_OPERATOR,
            genesis_height,
        )
        claim = wait_until_active_valid_claim(rpcs[JOINING_OPERATOR])
        assert (claim.deposit_idx, claim.assigned_operator) == (
            addition_deposit_idx,
            JOINING_OPERATOR,
        ), f"operator {JOINING_OPERATOR} must claim deposit {addition_deposit_idx}, got {claim}"
        payout_txid = wait_until_paid_out(
            self.bitcoin_rpc,
            addition_deposit_txid,
            addition_deposit_idx,
            JOINING_OPERATOR,
            operator_keys[JOINING_OPERATOR].GENERAL_WALLET,
        )
        payout_inputs = tx_inputs(self.bitcoin_rpc, payout_txid)
        assert any(txid == claim.claim_txid for txid, _ in payout_inputs), (
            f"payout {payout_txid} must spend claim {claim.claim_txid}, spent {payout_inputs}"
        )

        self.logger.info(
            f"Unstaking after the removal: operator {LEAVING_OPERATOR}'s stake is released"
        )
        for idx in removal_members:
            self._wait_until_stake_state(
                rpcs[idx], LEAVING_OPERATOR, addition_covenant, RpcStakeStateLabel.UNSTAKED
            )

        return True

    def _deposit(self, dev_cli: DevCli, node, member_rpcs: list, expected_idx: int) -> str:
        """Make a deposit at `expected_idx` that every member completes and ASM records.

        Returns the deposit txid.
        """
        deposit_txid = make_deposit(dev_cli, bridge_rpc_url(node), member_rpcs, expected_idx)
        wait_until_asm_deposit(self.asm_rpc, self.bitcoin_rpc, expected_idx)
        return deposit_txid

    def _wait_until_staked_for(self, rpc, members: list[int]):
        """Wait until `rpc`'s node reports a confirmed stake from every one of `members` for the
        signing set made of exactly `members`."""

        def staked() -> bool:
            confirmed: dict[str, set[int]] = {}
            for stake in get_stake_status(rpc):
                if stake.state is RpcStakeStateLabel.CONFIRMED:
                    confirmed.setdefault(stake.aggregate_pubkey, set()).add(stake.operator_idx)
            return set(members) in confirmed.values()

        wait_until(
            staked,
            timeout=300,
            error_msg=f"operators {members} must confirm their stakes for their signing set",
        )

    def _wait_until_stake_state(
        self, rpc, operator_idx: int, covenant: RpcCovenantId, state: RpcStakeStateLabel
    ):
        """Wait until `rpc`'s node reports `operator_idx`'s stake for `covenant` in `state`."""
        wait_until(
            lambda: get_operator_stake_status(rpc, operator_idx, covenant).state is state,
            timeout=300,
            error_msg=(
                f"operator {operator_idx}'s stake for covenant {covenant} must reach {state.value}"
            ),
        )

    def _assert_before(self, activation_height: int, event: str):
        tip = self.bitcoin_rpc.proxy.getblockcount()
        assert tip < activation_height, (
            f"{event} must happen before the activation height {activation_height}, tip is {tip}"
        )

    def _assert_restart_rejected(self, nodes: dict, node, schedule: list, mismatched_idx: int):
        """Restart `node` alone on `schedule` and check it exits over `mismatched_idx`.

        The node is left stopped.
        """
        if node.is_started():
            node.stop()
            time.sleep(5)  # ports need to be released before restarting
        write_operator_schedule(node, nodes, schedule)
        offsets = snapshot_log_offsets([node.props["logfile"]])
        node.start()

        exit_code = wait_until_exited(node)
        node.stop()
        assert exit_code != 0, f"a node rejecting its params must fail, exited with {exit_code}"
        wait_until_logs_match(
            offsets,
            lambda line: (
                f"registration {mismatched_idx} is missing or has conflicting historical "
                "configuration" in line
            ),
            error_msg=f"the node must name registration {mismatched_idx} as rewritten",
        )
