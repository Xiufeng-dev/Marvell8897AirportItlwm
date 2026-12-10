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
| WPA2-Personal | Implemented and hardware-tested | HAL handles the four-way handshake and key installation. It uses the 32-byte PMK supplied by the system when present, otherwise a PSK from the PSK file or boot-arg |
| 802.11n / HT | Enabled | Current operating target |
| 802.11ac / VHT | Experimental | Disabled by default; 80 MHz operation has had severe throughput problems |
| RX Block Ack aggregation | Disabled by default | Enabling RX BA was observed to trigger RX stalls sooner |
| Hibernate/wake | One cycle tested | Broader sleep and power-save support remains unverified; related features default to disabled |
| AWDL, AirDrop, Handoff | Not implemented | No AWDL interface or peer/data path |
| Long-duration stability | In progress | A one-hour test passed; longer stability is not established |

## Hardware validation

The **fix20** package fixes WPA2 key entry: an empty key handed over by the system is no longer treated as a PMK, and the four-way handshake now completes with the system-supplied key. On the target Surface Pro 4 the rebooted system associated on 5 GHz and recorded `wpa.src=3`, `msg1=1`, `msg2ok=2`, `msg3=1`, `keyptk=0`, `installed=1`, `port.open=1`, followed by DHCP, gateway ping 3/3 and HTTP 200.

The previous **fix19** package corrected RX ring rollover-phase handling. Recorded tests include a 45-minute single-stream run, a one-hour local HTTP transfer with 7,157,879 received frames at approximately 2.5–2.7 MB/s, AP switching with WPA2 traffic, and one hibernate/wake cycle. No RX stall was observed during the reported network tests; after the tested wake cycle, the interface reacquired an address and ping and HTTP checks succeeded. The package notes omit private addresses, SSIDs, and credential values.

These are bounded tests on one machine. One successful hibernate/wake cycle does not establish general sleep support, repeated-cycle reliability, or stability after wake beyond the recorded checks. The results also do not establish long-term reliability or compatibility with other hardware, firmware, access points, or macOS versions.

## Download and install

The [fix20 release](https://github.com/Xiufeng-dev/Marvell8897AirportItlwm/releases/tag/fix20) provides `Marvell8897AirportItlwm-fix20.zip`. Extract the archive, open Terminal in that folder and run:

```sh
sudo bash install.sh
```

The script verifies the binary hash, backs up an existing kext, installs it, waits for the approval in System Settings → Privacy & Security, commits the auxiliary collection and offers to reboot. The manual commands are in the included `README.md`; note that the old bundle must be removed before copying and `kmutil load` must not use `-z`. Check the release notes and checksum before installing. The package is experimental and was validated only on the listed Surface Pro 4 configuration.

## Known limitations

- Only WPA2-Personal with CCMP is implemented. WPA3-SAE, networks requiring PMF/802.11w, TKIP group ciphers and 802.1X/enterprise authentication are not supported.
- RX stalls remain possible during longer runs; the firmware-side root cause is not known.
- Network switching is limited. Switching while connected may require disconnecting first.
- VHT and RX Block Ack are disabled by default due to data-path stability and throughput issues.
- Only one hibernate/wake cycle has been tested; repeated cycles, AP switching after wake, and a post-wake soak longer than one hour remain unverified. Power-save is disabled by default, and WPA2 group-key rekey needs further validation.
- AWDL, AirDrop, and Handoff are not supported.

## Source and build status

The HAL and AirportItlwm overlay files in this repository match the source hashes recorded for fix20 in [BUILD_INFO.md](BUILD_INFO.md). The complete, unmodified AirportItlwm v2.2.0 tree is not vendored; obtain that upstream release separately. The required Marvell firmware is provided as a separate binary under its own redistribution terms, documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The manifest records the firmware input and the generated firmware wrapper used by the build.

A matching build requires AirportItlwm v2.2.0, the Monterey macOS Kernel SDK, Xcode 14.2, and the firmware input identified in the manifest. Generate the local firmware wrapper with `python tools/generate_fw_image.py firmware/pcie8897_uapsta.bin kext/Marvell8897/FwImage.cpp`, then apply the listed overlay to the upstream tree. The generated wrapper is ignored by Git because the firmware license permits binary redistribution only. This repository is a source snapshot plus overlay, not a self-contained Xcode build tree.

## First known native Wi-Fi implementation

As of **2026-12-03**, our search of publicly indexed projects found no earlier hardware-tested 88W8897 implementation for macOS that exposes the adapter through the native Wi-Fi/AirPort interface. On that limited basis, this is, to our knowledge, the **first publicly documented and hardware-tested native Wi-Fi/AirPort implementation we found for the 88W8897**. This is not a claim to be the first macOS driver of any kind, and it cannot rule out private, unindexed, or unpublished work.

One related project, [samjay22/MarvellW8897](https://github.com/samjay22/MarvellW8897), reports WPA2 association, DHCP, and packet traffic in macOS Sequoia Recovery. Its README describes an `IOEthernetController`-style interface, says native Wi-Fi menu integration remains open work, and notes that installed macOS operation is not yet verified. It is a separate 88W8897 bring-up effort using a different interface path.

## Lineage and licensing

- [OpenIntelWireless/itlwm](https://github.com/OpenIntelWireless/itlwm) v2.2.0 provides the AirportItlwm integration and `itl80211` baseline.
- [Linux mwifiex](https://github.com/torvalds/linux/tree/master/drivers/net/wireless/marvell/mwifiex) is used as a hardware-protocol and data-path reference.

Project source in this repository is licensed under the GNU GPL, version 2 only (GPL-2.0-only); see [LICENSE](LICENSE). Preserve the upstream copyright and license notices in AirportItlwm-derived files. Firmware remains subject to separate third-party terms and is not relicensed by this repository. See [third-party notices](THIRD_PARTY_NOTICES.md).

The fix19 kext hash and project source hashes are recorded in [BUILD_INFO.md](BUILD_INFO.md). The Marvell firmware remains separately licensed; the required notice and restrictions are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and are included in the release ZIP.

## Reporting an issue

Include the adapter, macOS version, package version, and steps to reproduce. Before posting logs publicly, remove network addresses, MAC addresses, SSIDs, usernames, and other personal information.
