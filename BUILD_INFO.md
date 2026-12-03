# fix19 build manifest

This manifest identifies the source inputs represented by the fix19 release asset. It omits local account names, filesystem paths, network names, and test addresses from the original build log.

## Build artifact

- Upstream base: [OpenIntelWireless/itlwm v2.2.0](https://github.com/OpenIntelWireless/itlwm/tree/v2.2.0)
- Target: AirportItlwm Monterey, macOS 12.7.6, x86_64
- Build time: 2026-11-24 23:19 (UTC+8)
- Build environment: Xcode 14.2
- Kext SHA-256: `0361763664d9f094595befa45e100a98bbd3733550d0312a4aefcf9f96397f17`
- Release ZIP SHA-256 (repacked 2026-12-03): `f48785a71020976e6594c4518d6b6e184b38df252945697e29b386b849a7d200`
- Previous ZIP SHA-256 (superseded asset): `a06ca125e58c39cad571c41089a10511ba79e70f55d5b8cd7c78f770c546819d`

## Project source hashes

| Source input | SHA-256 |
|---|---|
| `kext/Marvell8897AirportNative/hal_mw8897/ItlMw8897.cpp` | `a49551a294482d812fa266f213c170419011b5440f0a80d409b7a4971193db40` |
| `kext/Marvell8897AirportNative/hal_mw8897/ItlMw8897.hpp` | `8e44eaa5ee16e4981bde7a30c7d963fb5c148f6cfe33872a178ddbc1e867b93c` |
| `kext/Marvell8897AirportNative/hal_mw8897/wpa/WpaCrypto.cpp` | `e6367e3ee2621ce0e294e2991f0cf0236fa062099a5d28c57b395e48dc9894b9` |
| `kext/Marvell8897AirportNative/hal_mw8897/wpa/WpaHandshake.cpp` | `6499bea887ce5ef1cceddab1f0be3d28905173d42ed0be8c78e0b64d086add8a` |
| `kext/Marvell8897AirportNative/hal_mw8897/wpa/WpaSupp.cpp` | `3b324e94ee910a31aa9d042edaf15cfcbb8beb9abdfd328e3df2ec2fd2a020b2` |
| `kext/Marvell8897AirportNative/hal_mw8897/wpa/WpaNative.cpp` | `af1b5edc3e9a1f718a68d22ef46a5abb1ccdf5db5f9c1d89692a489d2364b467` |
| `kext/Marvell8897AirportNative/overlay/AirportItlwm/AirportItlwm.cpp` | `2f37fd0a40676fdcba164030d81458a17ac25addea128d104f0523b8743f8ecd` |
| `kext/Marvell8897AirportNative/overlay/AirportItlwm/AirportItlwm.hpp` | `cc44bcd5239f9c4265b6df8b2dd8f01dfb431e27dd0ebfaf62dae8063f975bff` |
| `kext/Marvell8897AirportNative/overlay/AirportItlwm/AirportItlwm-Monterey-Info.plist` | `276ad7cfdd6aacdfe4edb71d9932e85dec592e1ce5f170592cc7c2d2899c7335` |
| `kext/Marvell8897AirportNative/overlay/itlwm.xcodeproj/project.pbxproj` | `d9e8a17bcd11634d7db59eeebdc74ac0f7b7c36e8b3e8e87dac082e539ba7829` |

## Separately licensed firmware input

- Firmware: `firmware/pcie8897_uapsta.bin`
- Firmware SHA-256: `749524a74f33fb2b0cb96ca53996c3222ceb3ba5268d2ab383df5c90fb14d808`
- Generated build wrapper SHA-256: `bde11fa3c1d65d58edf3e11c25ecea16fe388462239711fa551cd19dd7f5cb65`
- Firmware terms: binary redistribution for use with Marvell silicon only; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The generated wrapper is firmware data represented as a C array and is not included as source text. The firmware itself is distributed as a separate binary input under its own notice.
