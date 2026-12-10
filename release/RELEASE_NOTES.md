# fix20 — WPA2 key entry fix

This release fixes WPA2 key handling for the Marvell 88W8897. The driver now treats the association key from airportd as a PMK only when `key_len` is 32 bytes. An empty or other-length key clears the PSK flag and falls back to the PSK file or boot-arg, and an all-zero system PMK is ignored. Previously the empty buffer was used as the PMK, the AP rejected the resulting msg2, msg3 never arrived, and DHCP could not start.

## Hardware validation

On one Surface Pro 4 running macOS 12.7.6, the rebooted system associated on 5 GHz and completed the four-way handshake with the system-supplied key: `wpa.src=3`, `pmkfp=53466174` (not the zero-key `de8a847b`), `msg1=1`, `msg2ok=2`, `msg3=1`, `keyptk=0`, `keygtk=0`, `installed=1`. `port.open=1`; DHCP BOUND, gateway ping 3/3, HTTP 200. Test notes omit private addresses, SSIDs and credential values.

Only WPA2-Personal with CCMP is implemented; WPA3-SAE, networks requiring PMF/802.11w, TKIP group ciphers and 802.1X/enterprise authentication are not supported. These results are from one machine and do not establish long-term stability or compatibility with other hardware or macOS releases.

## Package verification

- ZIP SHA-256: `c093a835822078eb24058b0fcd7397786e3ed4342497af2a5a6232d5ca1b77e2`
- Kext SHA-256: `c4a3b79f942c9a32236b9f6bd362a1060445ff7900c3ba0fe0a61fa57e1af9d7`
- Source hashes: [`BUILD_INFO.md`](../BUILD_INFO.md)

Bilingual README and changelog; test notes anonymized; Marvell firmware notice included in the ZIP.

The ZIP now includes `install.sh`. Extract the archive and run `sudo bash install.sh` from that folder; it verifies the binary hash, backs up an existing kext, installs it, waits for the privacy approval, commits the auxiliary collection and offers to reboot. The manual commands also changed: remove the old bundle before copying, and do not pass `-z` to `kmutil load` (it skips the approval check).

Read the included `README.md` before installation. This experimental package targets AirportItlwm for Monterey on a Surface Pro 4 with Marvell 88W8897. Firmware use is limited to Marvell silicon products; the required notice and restrictions are included as `THIRD_PARTY_NOTICES.md`.
