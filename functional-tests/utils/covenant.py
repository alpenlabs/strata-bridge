import logging

from rpc.types import RpcCovenantId, RpcCurrentCovenant
from utils.utils import wait_until


def get_current_covenant(bridge_rpc) -> RpcCurrentCovenant:
    """Return the bridge node's current covenant and its deposit admission."""
    return RpcCurrentCovenant.from_json(bridge_rpc.stratabridge_currentCovenant())


def mine_until_processed(bitcoin_rpc, mining_address: str, bridge_rpcs: list, height: int) -> None:
    """Mine one block per poll until every node reports `height` as processed.

    A node processes blocks only as new ones arrive, so a node that starts behind the tip stays
    behind until a block is mined. A block that reaches a node before it subscribes to blocks is
    missed, so every poll that finds a node behind mines another.
    """

    def caught_up() -> bool:
        reported = [rpc.stratabridge_currentCovenant() for rpc in bridge_rpcs]
        if all(
            current is not None and RpcCurrentCovenant.from_json(current).processed_height >= height
            for current in reported
        ):
            return True
        bitcoin_rpc.proxy.generatetoaddress(1, mining_address)
        return False

    wait_until(
        caught_up,
        timeout=120,
        step=5,
        error_msg=f"every node must process height {height}",
    )


def wait_until_current_covenant(
    bridge_rpcs: list,
    members: list[int],
    activation_height: int | None = None,
    admission_status: str | None = "ready",
    timeout: int = 600,
) -> RpcCovenantId:
    """Wait until every node reports the same current covenant with `members`.

    The covenant must also have `admission_status`, unless it is `None`, and, when given,
    `activation_height`.
    Returns the covenant all nodes agree on.
    """
    result: dict[str, RpcCovenantId | None] = {"covenant": None}

    def check():
        reported = [get_current_covenant(rpc) for rpc in bridge_rpcs]
        logging.info(f"Current covenants: {reported}")
        matching = all(
            current.members == members
            and (admission_status is None or current.admission_status == admission_status)
            and (
                activation_height is None or current.covenant.activation_height == activation_height
            )
            for current in reported
        )
        if not matching:
            return False

        covenants = {current.covenant for current in reported}
        assert len(covenants) == 1, f"nodes disagree on the current covenant: {reported}"
        result["covenant"] = covenants.pop()
        return True

    wait_until(
        check,
        timeout=timeout,
        step=1,
        error_msg=(
            f"Timeout after {timeout}s waiting for every node to report covenant members "
            f"{members}"
            + ("" if admission_status is None else f" with admission `{admission_status}`")
            + ("" if activation_height is None else f" activated at {activation_height}")
        ),
    )
    covenant = result["covenant"]
    assert covenant is not None
    return covenant
