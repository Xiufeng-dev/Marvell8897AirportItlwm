# Marvell 88W8897 AirportItlwm

**Native macOS Wi-Fi for the Marvell AVASTAR 88W8897 PCIe adapter.**

This project brings the 88W8897 (`11ab:2b38`) in the Surface Pro 4 to macOS through the native Wi-Fi interface. It reuses the `IO80211Controller` integration and `itl80211` networking stack from [AirportItlwm](https://github.com/OpenIntelWireless/itlwm) v2.2.0, with a purpose-built `hal_mw8897` hardware backend.

[简体中文](README.zh-CN.md)

> **Experimental, device-specific software.** Hardware validation is limited to a Surface Pro 4 running macOS 12.7.6. Other machines and macOS releases are unverified.

## What works

| Feature | Status | Details |
|---|---|---|
| PCIe initialization and firmware startup | Implemented | Marvell 88W8897 PCIe (`11ab:2b38`) |
| Native Wi-Fi interface | Tested | Scanning, association, and IP traffic on the target system |
| WPA2-Personal | Implemented and hardware-tested | HAL handles the four-way handshake and key installation; a network PSK is required |
| 802.11n / HT | Enabled | Current operating target |
| 802.11ac / VHT | Experimental | Disabled by default; 80 MHz operation has had severe throughput problems |
| RX Block Ack aggregation | Disabled by default | Enabling RX BA was observed to trigger RX stalls sooner |
| Sleep and power save | Not validated | Related features remain disabled by default |
| AWDL, AirDrop, Handoff | Not implemented | No AWDL interface or peer/data path |
| Long-duration stability | In progress | A one-hour test passed; longer stability is not established |

## Hardware validation

The latest prepared package, **fix19**, corrects the RX ring rollover-phase handling. On the target Surface Pro 4, the project recorded a one-hour local HTTP transfer with 7,157,879 received frames at approximately 2.5–2.7 MB/s and no observed RX stall.

This is a bounded test on one machine. It does not establish long-term reliability or compatibility with other hardware, firmware, access points, or macOS versions. Sleep testing was not performed for this package.

## Download and install

The [fix19 release](https://github.com/walker60474-code/Marvell8897AirportItlwm/releases/tag/fix19) provides `Marvell8897AirportItlwm-fix19.zip`. The archive contains the Monterey kext and its install instructions. Check the release notes and checksum before installing. The package is experimental and was validated only on the listed Surface Pro 4 configuration.

## Known limitations

- RX stalls remain possible during longer runs; the firmware-side root cause is not known.
- Network switching is limited. Switching while connected may require disconnecting first.
- VHT and RX Block Ack are disabled by default due to data-path stability and throughput issues.
- Sleep/power-save behavior and WPA2 group-key rekey need further validation.
- AWDL, AirDrop, and Handoff are not supported.

## Source and build status

The HAL and AirportItlwm overlay files in this repository match the source hashes recorded for fix19 in [BUILD_INFO.md](BUILD_INFO.md). The complete, unmodified AirportItlwm v2.2.0 tree is not vendored; obtain that upstream release separately. The required Marvell firmware is provided as a separate binary under its own redistribution terms, documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The manifest records the firmware input and the generated firmware wrapper used by the build.

A matching build requires AirportItlwm v2.2.0, the Monterey macOS Kernel SDK, Xcode 14.2, and the firmware input identified in the manifest. Generate the local firmware wrapper with `python tools/generate_fw_image.py firmware/pcie8897_uapsta.bin kext/Marvell8897/FwImage.cpp`, then apply the listed overlay to the upstream tree. The generated wrapper is ignored by Git because the firmware license permits binary redistribution only. This repository is a source snapshot plus overlay, not a self-contained Xcode build tree.

## First known native Wi-Fi implementation

As of **2026-12-03**, our search of publicly indexed projects found no earlier hardware-tested 88W8897 implementation for macOS that exposes the adapter through the native Wi-Fi/AirPort interface. On that limited basis, this is, to our knowledge, the **first publicly documented and hardware-tested native Wi-Fi/AirPort implementation we found for the 88W8897**. This is not a claim to be the first macOS driver of any kind, and it cannot rule out private, unindexed, or unpublished work.

One related project, [samjay22/MarvellW8897](https://github.com/samjay22/MarvellW8897), reports WPA2 association, DHCP, and packet traffic in macOS Sequoia Recovery. Its README describes an `IOEthernetController`-style interface, says native Wi-Fi menu integration remains open work, and notes that installed macOS operation is not yet verified. It is a separate 88W8897 bring-up effort using a different interface path.

## Lineage and licensing

- [OpenIntelWireless/itlwm](https://github.com/OpenIntelWireless/itlwm) v2.2.0 provides the AirportItlwm integration and `itl80211` baseline.
- [Linux mwifiex](https://github.com/torvalds/linux/tree/master/drivers/net/wireless/marvell/mwifiex) is used as a hardware-protocol and data-path reference.

Project source in this repository is licensed under the GNU GPL, version 2 only (GPL-2.0-only); see [LICENSE](LICENSE). Preserve the upstream copyright and license notices in AirportItlwm-derived files. Firmware remains subject to separate third-party terms and is not relicensed by this repository. See [third-party notices](THIRD_PARTY_NOTICES.md).

The fix19 binary does not correspond to the source snapshot in this repository, and the complete corresponding source and build inputs are not included. Do not publish this binary as a GPL release asset until source correspondence and firmware redistribution notices are resolved.

## Reporting an issue

Include the adapter, macOS version, package version, and steps to reproduce. Before posting logs publicly, remove network addresses, MAC addresses, SSIDs, usernames, and other personal information.
