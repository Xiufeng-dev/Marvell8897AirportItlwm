# Third-party notices and source correspondence

## Project license

The project source in this repository is distributed under the GNU General Public License, version 2 only (GPL-2.0-only), as stated in `LICENSE`. The AirportItlwm-derived overlay is based on OpenIntelWireless/itlwm v2.2.0, which includes the same GNU GPL version 2 license. Existing copyright and license notices in upstream-derived files must be preserved.

## Linux mwifiex

Linux mwifiex is used as a reference for the Marvell command and data-path behavior. The upstream Linux source is licensed under GPL-2.0-only. The mwifiex source tree is not included in this prepared snapshot.

## Firmware

The 88W8897 firmware embedded in the prebuilt kext is third-party material and is not relicensed by this repository's GPL-2.0-only license. Its exact redistribution terms and required notices must be reviewed and included before publishing the binary package.

## Prebuilt kext source correspondence

The included fix19 kext was built from a source revision that is not represented by the source snapshot in this repository. This repository therefore does not currently provide the complete, corresponding, machine-readable source and build inputs for that binary. Do not publish the prebuilt kext as a GPL-covered release asset until the exact source and required firmware notices are provided, or remove the binary asset from the public release.
