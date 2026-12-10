# Safe harbour (hard bridge upgrade)

How the node reacts to the Security Council's emergency signal: the latch, the admission halt, the abort window, the sweep, and what keeps running.

## Signal path

_ASM tip query, first-write latch, persistence, restored latch seeding a scan. Source: opset-and-sweep.md, asm-integration.md_

## Admission halt and abort window

_Which deposits abort and which proceed to sweep. Source: opset-and-sweep.md_

## The sweep round

_Who signs (the deposit's own covenant), the transaction shape, the CPFP anchor, identical broadcast. Source: opset-and-sweep.md, tx-graph.md_

## Duty suppression

_The suppressed list and the defensive duties that never are. Source: bridge-sm.md_

## Operator risks

_Liveness of old covenant members, nodes latching at different times. Source: opset-and-sweep.md_
