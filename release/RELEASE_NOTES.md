# fix19 · RX ring phase correction

**Status: local candidate only.** The prebuilt package is not included in this public-source repository snapshot. Its exact corresponding source revision/build inputs and the firmware redistribution terms must be resolved before publishing the binary.

## Change summary

fix19 corrects the empty-ring rollover phase for the Marvell 88W8897 PCIe RX ring. The host and firmware use opposite rollover phases when the ring is empty. The corrected not-empty predicate is used by RX polling, and nudge/resync publish the same opposite-phase empty value. Each service pass remains bounded to at most 32 descriptors.

## Recorded hardware validation

On one Surface Pro 4 running macOS 12.7.6, the project recorded a 45-minute single-stream run and a one-hour local HTTP load (7,157,879 RX frames, approximately 2.5–2.7 MB/s) without an observed RX stall. These results do not establish long-term stability or compatibility with other systems. Sleep testing was not performed.

## Binary identifiers (for local candidate verification only)

- Kext SHA-256: `0361763664d9f094595befa45e100a98bbd3733550d0312a4aefcf9f96397f17`
- Local sanitized ZIP SHA-256: `a06ca125e58c39cad571c41089a10511ba79e70f55d5b8cd7c78f770c546819d`

The ZIP hash refers to the local candidate before this text was updated and is not a public release checksum. Recompute it if the package text changes.
