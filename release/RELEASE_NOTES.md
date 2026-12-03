# fix19 — RX ring phase correction

This release corrects the empty-ring rollover phase used by the Marvell 88W8897 PCIe RX ring. The host and firmware use opposite rollover phases when the ring is empty. RX polling now uses the corrected not-empty predicate, and nudge/resync publish the matching empty-ring value. Each service pass remains bounded to at most 32 descriptors.

## Hardware validation

On one Surface Pro 4 running macOS 12.7.6, recorded tests include a 45-minute single-stream run, a one-hour local HTTP load (7,157,879 received frames at approximately 2.5–2.7 MB/s), WPA2 AP switching, and one hibernate/wake cycle. No RX stall was observed during the reported network tests; after the tested wake cycle, the interface reacquired an address and ping and HTTP checks succeeded. Repeated sleep cycles, AP switching after wake, and a post-wake soak longer than one hour remain unverified. Test notes omit private addresses, SSIDs, and credential values.

## Package checksums

- ZIP SHA-256: `f48785a71020976e6594c4518d6b6e184b38df252945697e29b386b849a7d200`
- Kext SHA-256: `0361763664d9f094595befa45e100a98bbd3733550d0312a4aefcf9f96397f17`
- Source hashes: [`BUILD_INFO.md`](../BUILD_INFO.md)

## Install

Read the included `README.md` before installing. This experimental build targets AirportItlwm for Monterey on a Surface Pro 4 with Marvell 88W8897.

The kext embeds Marvell firmware. Its required redistribution notice and restrictions are included in the ZIP as `THIRD_PARTY_NOTICES.md`; use is limited to Marvell silicon products.
