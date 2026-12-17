//! This module handles routing of cross-state-machine signals within the `strata-bridge`.

use strata_bridge_sm::{
    deposit::events::DepositEvent,
    graph::events::GraphEvent,
    operator_set::OperatorSetSignal,
    signals::{DepositSignal, DepositToGraph, GraphSignal, GraphToDeposit, Signal},
};

use crate::{
    errors::{PipelineError, ProcessError},
    sm_registry::SMRegistry,
    sm_types::{SMEvent, SMId},
};

/// Routes a given signal to the appropriate state machine(s) based on the provided registry and
/// returns a mapping of state machine IDs to the events that should be processed by those state
/// machines as a result of the signal.
pub fn route_signal(
    registry: &SMRegistry,
    signal: Signal,
) -> Result<Vec<(SMId, SMEvent)>, PipelineError> {
    Ok(match signal {
        Signal::FromOperatorSet(OperatorSetSignal::InitializeStake {
            stake_key,
            operator_table,
        }) => {
            let block_height = registry
                .get_operator_set()
                .ok_or(ProcessError::SMNotFound(SMId::OperatorSet))?
                .last_block_height();
            vec![(
                SMId::Stake(stake_key),
                SMEvent::InitializeStake {
                    operator_table: Box::new(operator_table),
                    block_height,
                },
            )]
        }
        Signal::FromDeposit(deposit_signal) => match deposit_signal {
            DepositSignal::ToGraph(deposit_to_graph) => match deposit_to_graph {
                msg @ DepositToGraph::CooperativePayoutFailed { graph_idx, .. } => {
                    let event: SMEvent = GraphEvent::DepositMessage(msg).into();

                    registry
                        .get_graph_ids()
                        .into_iter()
                        .filter(|id| *id == graph_idx)
                        .map(|graph_id| (graph_id.into(), event.clone()))
                        .collect()
                }
                msg @ (DepositToGraph::DepositRequestTakenBack { deposit_idx, .. }
                | DepositToGraph::ParticipationAccepted { deposit_idx }) => {
                    let event: SMEvent = GraphEvent::DepositMessage(msg).into();

                    registry
                        .get_graph_ids()
                        .into_iter()
                        .filter(|id| id.deposit == deposit_idx)
                        .map(|graph_id| (graph_id.into(), event.clone()))
                        .collect()
                }
            },
        },

        Signal::FromGraph(graph_signal) => match graph_signal {
            GraphSignal::ToDeposit(graph_to_deposit) => match graph_to_deposit {
                msg @ GraphToDeposit::GraphAvailable { deposit_idx, .. } => {
                    let event: SMEvent = DepositEvent::GraphMessage(msg).into();

                    registry
                        .get_deposit_ids()
                        .into_iter()
                        .filter(|idx| *idx == deposit_idx)
                        .map(|deposit_id| (SMId::Deposit(deposit_id), event.clone()))
                        .collect()
                }
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use strata_bridge_primitives::{
        covenant::{CovenantId, StakeKey},
        types::GraphIdx,
    };
    use strata_bridge_test_utils::prelude::generate_txid;

    use super::*;
    use crate::testing::{test_operator_set_sm, test_operator_table, test_populated_registry};

    #[test]
    fn cooperative_payout_failed_routes_to_specific_graph() {
        let registry = test_populated_registry(2);
        let target_graph = GraphIdx {
            deposit: 0,
            operator: 1,
        };
        let signal = Signal::FromDeposit(DepositSignal::ToGraph(
            DepositToGraph::CooperativePayoutFailed {
                graph_idx: target_graph,
                assignee: 1,
            },
        ));

        let targets = route_signal(&registry, signal).unwrap();

        assert_eq!(targets.len(), 1);
        match &targets[0].0 {
            SMId::Graph(gidx) => assert_eq!(*gidx, target_graph),
            other => panic!("expected Graph SM ID, got {other}"),
        }
    }

    #[test]
    fn cooperative_payout_failed_no_matching_graph() {
        let registry = test_populated_registry(1);
        let signal = Signal::FromDeposit(DepositSignal::ToGraph(
            DepositToGraph::CooperativePayoutFailed {
                graph_idx: GraphIdx {
                    deposit: 99,
                    operator: 0,
                },
                assignee: 0,
            },
        ));

        let targets = route_signal(&registry, signal).unwrap();
        assert!(targets.is_empty());
    }

    #[test]
    fn cooperative_payout_failed_ignores_other_graphs() {
        let registry = test_populated_registry(3);
        let target_graph = GraphIdx {
            deposit: 1,
            operator: 2,
        };
        let signal = Signal::FromDeposit(DepositSignal::ToGraph(
            DepositToGraph::CooperativePayoutFailed {
                graph_idx: target_graph,
                assignee: 2,
            },
        ));

        let targets = route_signal(&registry, signal).unwrap();

        assert_eq!(targets.len(), 1);
        match &targets[0].0 {
            SMId::Graph(gidx) => {
                assert_eq!(*gidx, target_graph);
            }
            other => panic!("expected Graph SM ID, got {other}"),
        }
    }

    #[test]
    fn deposit_request_taken_back_routes_to_all_graphs_for_deposit() {
        let registry = test_populated_registry(3);
        let deposit_idx = 1;
        let signal = Signal::FromDeposit(DepositSignal::ToGraph(
            DepositToGraph::DepositRequestTakenBack {
                deposit_idx,
                takeback_txid: generate_txid(),
            },
        ));

        let targets = route_signal(&registry, signal).unwrap();

        assert_eq!(targets.len(), 3);
        let mut graph_ids: Vec<_> = targets
            .into_iter()
            .map(|(id, _event)| match id {
                SMId::Graph(graph_idx) => graph_idx,
                other => panic!("expected Graph SM ID, got {other}"),
            })
            .collect();
        graph_ids.sort();
        assert_eq!(
            graph_ids,
            vec![
                GraphIdx {
                    deposit: deposit_idx,
                    operator: 0,
                },
                GraphIdx {
                    deposit: deposit_idx,
                    operator: 1,
                },
                GraphIdx {
                    deposit: deposit_idx,
                    operator: 2,
                },
            ]
        );
    }

    #[test]
    fn deposit_request_taken_back_no_matching_deposit() {
        let registry = test_populated_registry(1);
        let signal = Signal::FromDeposit(DepositSignal::ToGraph(
            DepositToGraph::DepositRequestTakenBack {
                deposit_idx: 99,
                takeback_txid: generate_txid(),
            },
        ));

        let targets = route_signal(&registry, signal).unwrap();
        assert!(targets.is_empty());
    }

    #[test]
    fn participation_accepted_routes_to_all_graphs_for_deposit() {
        let registry = test_populated_registry(3);
        let deposit_idx = 1;
        let signal = Signal::FromDeposit(DepositSignal::ToGraph(
            DepositToGraph::ParticipationAccepted { deposit_idx },
        ));

        let targets = route_signal(&registry, signal).unwrap();

        assert_eq!(targets.len(), 3);
        assert!(
            targets
                .iter()
                .all(|(id, _event)| matches!(id, SMId::Graph(graph_idx) if graph_idx.deposit == deposit_idx)),
            "only the deposit's graphs are targeted: {targets:?}"
        );
    }

    #[test]
    fn graph_available_routes_to_deposit() {
        let registry = test_populated_registry(2);
        let signal = Signal::FromGraph(GraphSignal::ToDeposit(GraphToDeposit::GraphAvailable {
            claim_txid: generate_txid(),
            deposit_idx: 1,
            operator_idx: 0,
        }));

        let targets = route_signal(&registry, signal).unwrap();

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].0, SMId::Deposit(1));
    }

    #[test]
    fn graph_available_no_matching_deposit() {
        let registry = test_populated_registry(1);
        let signal = Signal::FromGraph(GraphSignal::ToDeposit(GraphToDeposit::GraphAvailable {
            claim_txid: generate_txid(),
            deposit_idx: 99,
            operator_idx: 0,
        }));

        let targets = route_signal(&registry, signal).unwrap();
        assert!(targets.is_empty());
    }
    #[test]
    fn initialization_routes_even_when_the_stake_does_not_exist() {
        let mut registry = test_populated_registry(0);
        registry
            .insert_operator_set(test_operator_set_sm())
            .unwrap();
        let table = test_operator_table(3, 0).into_public();
        let stake_key = StakeKey::new(CovenantId::from_operator_table(&table, 10).unwrap(), 0);
        let signal = OperatorSetSignal::InitializeStake {
            stake_key,
            operator_table: table.clone(),
        }
        .into();
        assert_eq!(
            route_signal(&registry, signal).unwrap(),
            vec![(
                SMId::Stake(stake_key),
                SMEvent::InitializeStake {
                    operator_table: Box::new(table),
                    block_height: registry.get_operator_set().unwrap().last_block_height(),
                }
            )]
        );
    }
}
