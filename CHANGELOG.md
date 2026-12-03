# fix19

## Summary

Fix the RX ring rollover-phase encoding for the Marvell 88W8897 PCIe data path. The firmware and host use opposite rollover phases when the ring is empty. The previous host-side equality check treated the initial empty ring as non-empty and consumed zero-length descriptors, which could leave the receive ring running in the wrong phase.

## Changes

- Use the mwifiex-style not-empty predicate in `hwPollRx()`.
- Publish the opposite-phase empty value in `mwRxNudge()` and `mwRxResync()`.
- Keep RX draining bounded to a fixed maximum of 32 descriptors per service pass.

## Validation recorded by the project

- Build hash: `0361763664d9f094595befa45e100a98bbd3733550d0312a4aefcf9f96397f17`.
- A 45-minute single-stream test completed without an observed RX stall.
- A one-hour local HTTP load recorded 7,157,879 RX frames at approximately 2.5–2.7 MB/s, with no observed RX stall.
- Sleep testing was not performed.

These results are from one Surface Pro 4 running macOS 12.7.6 and do not establish compatibility or long-term stability on other systems.

See the fix19 ZIP's README for the installation and rollback commands.
