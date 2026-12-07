# fix20 build manifest

This manifest identifies the source inputs represented by the fix20 release asset. It omits local account names, filesystem paths, network names, and test addresses from the original build log.

## Build artifact

- Upstream base: [OpenIntelWireless/itlwm v2.2.0](https://github.com/OpenIntelWireless/itlwm/tree/v2.2.0)
- Target: AirportItlwm Monterey, macOS 12.7.6, x86_64
- Build time: 2026-12-07 18:54 (UTC+8)
- Build environment: Xcode 14.2
- Kext SHA-256: `c4a3b79f942c9a32236b9f6bd362a1060445ff7900c3ba0fe0a61fa57e1af9d7`
- Kext size: 16,706,560 bytes
- Release ZIP SHA-256: `c4305b2f2a2b59f49a298335bc74526049311c55550ece71406f12206d6b7051`
- Previous release: fix19, kext `0361763664d9…97f17`, ZIP `f48785a71020…a7d200`

## Project source hashes

| Source input | SHA-256 |
|---|---|
| `kext/Marvell8897AirportNative/hal_mw8897/ItlMw8897.cpp` | `a49551a294482d812fa266f213c170419011b5440f0a80d409b7a4971193db40` |
| `kext/Marvell8897AirportNative/hal_mw8897/ItlMw8897.hpp` | `8e44eaa5ee16e4981bde7a30c7d963fb5c148f6cfe33872a178ddbc1e867b93c` |
| `kext/Marvell8897AirportNative/hal_mw8897/wpa/WpaCrypto.cpp` | `e6367e3ee2621ce0e294e2991f0cf0236fa062099a5d28c57b395e48dc9894b9` |
| `kext/Marvell8897AirportNative/hal_mw8897/wpa/WpaHandshake.cpp` | `6499bea887ce5ef1cceddab1f0be3d28905173d42ed0be8c78e0b64d086add8a` |
| `kext/Marvell8897AirportNative/hal_mw8897/wpa/WpaSupp.cpp` | `3b324e94ee910a31aa9d042edaf15cfcbb8beb9abdfd328e3df2ec2fd2a020b2` |
| `kext/Marvell8897AirportNative/hal_mw8897/wpa/WpaNative.cpp` | `9fe315b89b7203f46cc6b23a18c8031b69416e7c55a4c0fb13ff2d260d828906` |
| `kext/Marvell8897AirportNative/overlay/AirportItlwm/AirportItlwm.cpp` | `09ad9d1859d7e71d6ddcd132f361cdfc457c5e747a2f16195e16a45f6aa0db3e` |
| `kext/Marvell8897AirportNative/overlay/AirportItlwm/AirportItlwm.hpp` | `cc44bcd5239f9c4265b6df8b2dd8f01dfb431e27dd0ebfaf62dae8063f975bff` |
| `kext/Marvell8897AirportNative/overlay/AirportItlwm/AirportItlwm-Monterey-Info.plist` | `276ad7cfdd6aacdfe4edb71d9932e85dec592e1ce5f170592cc7c2d2899c7335` |
| `kext/Marvell8897AirportNative/overlay/itlwm.xcodeproj/project.pbxproj` | `d9e8a17bcd11634d7db59eeebdc74ac0f7b7c36e8b3e8e87dac082e539ba7829` |

## Separately licensed firmware input

- Firmware: `firmware/pcie8897_uapsta.bin`
- Firmware SHA-256: `749524a74f33fb2b0cb96ca53996c3222ceb3ba5268d2ab383df5c90fb14d808`
- Generated build wrapper SHA-256: `bde11fa3c1d65d58edf3e11c25ecea16fe388462239711fa551cd19dd7f5cb65`
- Firmware terms: binary redistribution for use with Marvell silicon only; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The generated wrapper is firmware data represented as a C array and is not included as source text. The firmware itself is distributed as a separate binary input under its own notice.
