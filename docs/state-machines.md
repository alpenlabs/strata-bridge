# State machines

`crates/bridge-sm`: the shared shape of the four pure state machines, how they talk, how errors are classified, and how they are tested. Each machine has its own page.

## The four machines

_Deposit, graph, stake, operator set: key, lifetime, terminal states._

## Events, duties and signals

_`StateMutation`, the duty and signal types, retry and nag ticks as handlers._

## Error taxonomy

_`InvalidEvent` fatal, `Duplicate` and `Rejected` ignored, `soften_peer_event_error` at the peer boundary; stale `NewBlock` handling._

## Signals and cross-machine context

_Routing table and the preimage context._

## Safe-harbour suppression

_Which duties are dispatch-time filtered and which never are._

## Persistence rules

_Append-only enum variants, the variant-order test, config restored from storage._

## Protocol phase map

_Spec phase to state machine._

## Testing framework

_Transition helpers, the four property macros, `TestMusigSigner`, where helpers live now._
