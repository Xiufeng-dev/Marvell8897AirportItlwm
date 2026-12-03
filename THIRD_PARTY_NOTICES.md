# Third-party notices and source correspondence

## Project license

The project source in this repository is distributed under the GNU General Public License, version 2 only (GPL-2.0-only), as stated in `LICENSE`. The AirportItlwm-derived overlay is based on OpenIntelWireless/itlwm v2.2.0, which includes the same GNU GPL version 2 license. Existing copyright and license notices in upstream-derived files must be preserved.

## Linux mwifiex

Linux mwifiex is used as a reference for the Marvell command and data-path behavior. The upstream Linux source is licensed under GPL-2.0-only. The mwifiex source tree is not included in this prepared snapshot.

## Marvell 88W8897 firmware

The firmware image `firmware/pcie8897_uapsta.bin` is separate third-party material. It is not relicensed under GPL-2.0-only. The upstream Marvell notice permits redistribution in binary form for use only with Marvell silicon products, subject to reproducing the notice and disclaimer. Do not modify, reverse engineer, decompile, or disassemble the firmware.

The applicable notice is reproduced below:

```text
Copyright (c) 2019. Marvell International Ltd. All rights reserved.

Redistribution and use in binary form is permitted provided that the following
conditions are met:

1. Redistributions must reproduce the above copyright notice, this list of
conditions and the following disclaimer in the documentation and/or other
materials provided with the distribution.

2. Redistribution and use shall be used only with Marvell silicon products.
Any other use, reproduction, modification, translation, or compilation of the
Software is prohibited.

3. No reverse engineering, decompilation, or disassembly is permitted.

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, THIS SOFTWARE IS PROVIDED
“AS IS” WITHOUT WARRANTY OF ANY KIND, INCLUDING, WITHOUT LIMITATION, ANY EXPRESS
OR IMPLIED WARRANTIES OF MERCHANTABILITY, ACCURACY, FITNESS OR SUFFICIENCY FOR A
PARTICULAR PURPOSE, SATISFACTORY QUALITY, CORRESPONDENCE WITH DESCRIPTION, QUIET
ENJOYMENT OR NON-INFRINGEMENT OF THIRD PARTY INTELLECTUAL PROPERTY RIGHTS.
MARVELL, ITS AFFILIATES AND THEIR SUPPLIERS DISCLAIM ANY WARRANTY THAT THE
DELIVERABLES WILL OPERATE WITHOUT INTERRUPTION OR BE ERROR-FREE.
```

The fix19 kext embeds this firmware. The release package is accompanied by this notice through this file and the GitHub Release description.

## fix19 source correspondence

The fix19 kext binary SHA-256 is recorded in `BUILD_INFO.md`. All project HAL and overlay source files listed there match the build-record hashes. The firmware image is a separately licensed binary input; its generated C wrapper is not distributed as GPL source. The unmodified AirportItlwm v2.2.0 upstream tree remains available from OpenIntelWireless and is not vendored here.
