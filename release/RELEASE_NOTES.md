# fix19 — RX ring phase correction

This release corrects the empty-ring rollover phase used by the Marvell 88W8897 PCIe RX ring. The host and firmware use opposite rollover phases when the ring is empty. RX polling now uses the corrected not-empty predicate, and nudge/resync publish the matching empty-ring value. Each service pass remains bounded to at most 32 descriptors.

## Hardware validation

On one Surface Pro 4 running macOS 12.7.6, the project recorded a 45-minute single-stream run and a one-hour local HTTP load (7,157,879 received frames at approximately 2.5–2.7 MB/s) without an observed RX stall. Sleep testing was not performed for this package. These results do not establish long-term stability or compatibility with other hardware or macOS releases.

## Package checksums

- ZIP SHA-256: `a06ca125e58c39cad571c41089a10511ba79e70f55d5b8cd7c78f770c546819d`
- Kext SHA-256: `0361763664d9f094595befa45e100a98bbd3733550d0312a4aefcf9f96397f17`
- Source hashes: [`BUILD_INFO.md`](../BUILD_INFO.md)

## Install

Read the included `README.md` before installing. This experimental build targets AirportItlwm for Monterey on a Surface Pro 4 with Marvell 88W8897.

The kext embeds Marvell firmware. Its required redistribution notice and restrictions are included in [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md); use is limited to Marvell silicon products.
