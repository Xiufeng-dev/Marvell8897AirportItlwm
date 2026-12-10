# Marvell 88W8897 AirportItlwm

**在 macOS 原生 Wi‑Fi 界面中使用 Marvell AVASTAR 88W8897。**

目标设备为配备 PCIe `11ab:2b38` 的 Surface Pro 4。项目复用 [AirportItlwm](https://github.com/OpenIntelWireless/itlwm) v2.2.0 的 `IO80211Controller` / `itl80211`，并实现专用的 `hal_mw8897` 芯片后端。

> 这是针对单一设备与系统组合的个人移植项目。下表状态来自项目交接记录与 fix20/fix19 实测，不代表对其他硬件、macOS 版本或使用环境的支持承诺。

## 功能状态

| 功能 | 状态 | 说明 |
|---|---|---|
| PCIe 设备初始化、固件启动、HostCmd | ✅ 已实现 | 面向 Marvell 88W8897 PCIe 设备 |
| 扫描、站点关联、收发数据 | ✅ 已验证 | macOS 原生 Wi‑Fi 接口可获取网络连接 |
| WPA2-Personal | ✅ 已实现并有实机记录 | HAL 实现四次握手及密钥下发；优先使用系统提供的 32 字节 PMK，否则使用 PSK 文件或 boot-arg |
| 802.11n / HT | ✅ 已启用 | 当前主线以 HT 为目标 |
| 802.11ac / VHT | 🧪 实验性 | 80 MHz 曾出现严重数据吞吐问题；默认关闭，后续前置改动尚未构建验证 |
| RX Block Ack 聚合 | ⚠️ 默认关闭 | 实测启用后会显著提前触发 RX 停摆 |
| 休眠/唤醒 | 🧪 单次已测试 | 仅记录一次成功循环；更广泛的睡眠与省电支持仍未验证，相关功能默认关闭 |
| AWDL、隔空投送与接力 | ❌ 未实现 | 不提供 AWDL 虚拟接口与 peer 发现/传输 |
| 长期稳定性 | 🧪 仍需验证 | fix19 有 1 小时负载记录，不能据此推断更长时间稳定 |

## 实机记录

项目记录的目标配置为 Surface Pro 4、macOS 12.7.6、x86_64。fix20 修复 WPA2 密钥入口：系统交付的空密钥不再被当作 PMK，四次握手可以用系统提供的密钥完成；重启后记录到 `wpa.src=3`、`msg1=1`、`msg2ok=2`、`msg3=1`、`keyptk=0`、`installed=1`、`port.open=1`，随后 DHCP、网关 ping 3/3、HTTP 200。

此前的 fix19 修复 RX 环 rollover 相位处理，记录到 45 分钟单流测试、1 小时本地 HTTP 负载（RX 计数 7,157,879 帧、约 2.5–2.7 MB/s）、WPA2 AP 切换，以及一次休眠/唤醒循环。网络负载测试中没有观察到 RX 停摆；唤醒后接口重新获取地址，ping 与 HTTP 检查成功。测试说明已省略私网地址、SSID 和凭据值。详见 [发行记录](release/RELEASES.md) 和随包说明。

这些是单机有限测试。一次休眠/唤醒成功不能证明普遍睡眠支持、重复循环可靠性，或唤醒后的长期稳定性；其他设备、固件、路由器、信道和系统版本均需单独验证。

## 下载与安装

fix20 包可从 [GitHub Release](https://github.com/Xiufeng-dev/Marvell8897AirportItlwm/releases/tag/fix20) 下载：`Marvell8897AirportItlwm-fix20.zip`。解压后在该目录打开终端执行：

```sh
sudo bash install.sh
```

脚本会校验哈希、备份旧 kext、安装、等待“系统设置 → 隐私与安全性”的批准、提交 AuxKC，并询问是否重启。手工命令见包内 `README.md`；注意必须先删除旧 bundle 再复制，且 `kmutil load` 不要加 `-z`。安装前请阅读发行说明并核对校验和。该包仍属实验版本，目前只在所列 Surface Pro 4 配置上验证。

## 源码与构建

本仓库中的 HAL 和 AirportItlwm 覆盖文件与 fix20 构建记录中的源码哈希一致，详见 [BUILD_INFO.md](BUILD_INFO.md)。完整且未修改的 AirportItlwm v2.2.0 上游树未包含在本仓库中，构建时需另行取得。所需 Marvell 固件以独立二进制形式提供，并受单独的再分发条款约束，详见 [第三方声明](THIRD_PARTY_NOTICES.md)。清单记录了固件输入与构建时生成的固件封装文件。

匹配构建需要 AirportItlwm v2.2.0、Monterey macOS Kernel SDK、Xcode 14.2 和清单中标识的固件输入。先运行 `python tools/generate_fw_image.py firmware/pcie8897_uapsta.bin kext/Marvell8897/FwImage.cpp` 生成本地固件封装，再将覆盖文件应用到上游树。生成的封装文件会被 Git 忽略，因为固件许可只允许二进制再分发。本仓库提供源码快照及覆盖文件，不是可直接打开构建的完整 Xcode 工程树。

## 相关先行工作与“首个”范围

截至 2026-12-03 的公开资料检索中，我们没有找到更早有实机记录、并通过 macOS 原生 Wi‑Fi/AirPort 接口提供 88W8897 无线功能的实现。因此，本项目的谨慎表述是：**据目前检索到的公开资料，这是首个公开记录并经实机验证、通过 macOS 原生 Wi‑Fi/AirPort 接口支持 88W8897 的实现**；不声称它是任何形态下首个 macOS 驱动。

我们也找到相关项目 [samjay22/MarvellW8897](https://github.com/samjay22/MarvellW8897)。其 README 记录了在 macOS Sequoia Recovery 中完成 WPA2 关联、DHCP 和数据传输；同时明确说明其接口为 `IOEthernetController` 形态，不会显示在原生 Wi‑Fi 菜单，完整安装系统运行也尚未验证。它是有实际进展的 88W8897 macOS 移植，但采用不同的系统集成路径。

此结论只覆盖截至上述日期可检索到的公开项目，不能排除未公开、未索引或私人实现。
## 项目来源

- [OpenIntelWireless/itlwm](https://github.com/OpenIntelWireless/itlwm)：AirportItlwm 外壳与 `itl80211` 基线，v2.2.0。
- [Linux mwifiex](https://github.com/torvalds/linux/tree/master/drivers/net/wireless/marvell/mwifiex)：芯片命令、数据路径与行为参考。

本仓库项目源码按 GNU GPL 第 2 版（GPL-2.0-only）发布，详见 [LICENSE](LICENSE)。AirportItlwm 派生代码保留其上游版权与许可声明。固件仍受独立第三方条款约束，不因本仓库的 GPL 许可而改变，详见 [第三方声明](THIRD_PARTY_NOTICES.md)。

fix20 kext 与项目源码的哈希记录在 [BUILD_INFO.md](BUILD_INFO.md) 中。Marvell 固件仍受单独许可约束；所需声明和限制见 [第三方声明](THIRD_PARTY_NOTICES.md)，并已随发行 ZIP 附带。

## 已知问题与反馈

- 只实现 WPA2-Personal + CCMP；WPA3-SAE、要求 PMF/802.11w 的网络、TKIP 组密钥和 802.1X/企业网均不支持。
- RX 数据路径仍有长时间运行停摆风险；停摆根因尚未确定。
- 当前扫描/网络切换能力有限；已连接时切换网络可能需要先断开。
- WPA2 组密钥重协商与更长时间稳定性需要继续验证。
- 目前只测试过一次休眠/唤醒；重复循环、唤醒后 AP 切换及唤醒后超过 1 小时的负载均未验证，省电功能默认关闭。
- 暂不支持 AWDL、隔空投送与接力。

反馈问题时请提供设备型号、macOS 版本、驱动包版本和可复现步骤。公开日志前请检查并删除其中的网络地址、MAC、SSID、用户名及其他个人信息。
