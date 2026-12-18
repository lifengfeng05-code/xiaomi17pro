# OFF111V Wi-Fi 源码快照

这是 2026-12-18 在 Xiaomi 17 Pro 上构建并临时启动的内核输入。Mac VM 构建的内核 SHA256 为 `1498477ad92d10ecba37f0f36983b4b1e69105cf824bcd6dbd55c002f60f964e`。提交到 Git 时将三个文件的 CRLF 行尾统一为 LF，文件哈希以 [源码清单](SOURCE-SHA256SUMS.txt)为准。此目录保存源代码与补丁，不包含内核二进制、无线固件、IPSW、设备日志或网络凭据。

## 文件与构建关系

- `native/` 的 42 个文件放到 XNU 的 `bsd/dev/pandora_peach/`。其中 `PandoraWLAN.cpp` 放到 `iokit/Kernel/`，不要同时编进 C 源目录。
- `fuxi_wlan.c` 是该轮 VM 构建时替换 `bsd/dev/fuxi_wlan.c` 的输入。当前联网路径由 `pandora_peach_link=1` 选择，`fuxiwlan` 的早期 WCN7850 路径不应误认为已经验证的 Wi-Fi 数据路径。
- `lsqueue.patch`、`workq79.patch`、`scheduler79.patch`、`exit-probe.patch` 是该轮内核使用的 XNU 修改。应在与原始构建相同的 XNU 基线上按顺序检查并应用。
- 将 `bsd/dev/pandora_peach/` 下的 `.c` 文件逐项登记到 `xnu/bsd/conf/files`，将 `PandoraWLAN.cpp` 登记到 `xnu/iokit/conf/files`。原本的 XNU 和设备补丁、内核配置、SDK、预链接工具及启动镜像生成流程仍然是构建依赖，见仓库 [交接说明](../../../HANDOFF.md)。
- `test_peach_scan_security.c` 是不访问手机的安全信息解析测试，可在 Linux 上执行 `cc -std=c11 -fsanitize=address,undefined -I native test_peach_scan_security.c -o /tmp/peach-scan-test && /tmp/peach-scan-test`。

此快照依赖当时 VM 中已经打过补丁的 XNU 工作树。仓库当前 `main` 是较早的基础线，直接复制这些文件不足以重建同一个内核。构建时应先复核各补丁与基础线的差异，再通过官方的预链接和设备树检查。

## 已验证与未完成

OFF111V 的 COM3 日志显示扫描结果包含开放网络和 WPA2-PSK 候选。开放网络随后关联，en0 建立链路并取得 IPv4 和默认路由。WPA2-PSK 的完整四次握手、5 GHz 长时间扫描稳定性和互联网访问尚未验证。扫描诊断不输出密码、密钥或帧内容。旧版连接日志仍会输出所选网络名称，分享日志前需检查。

## 来源和许可证

Peach 协议核心来自 [UniXNU Peach 驱动](https://github.com/u0er/unixnu-wcn7860-wifidriver)，经 [ios-hyper](https://github.com/melvincarroz/ios-hyper/tree/1c4c015736ce8a049b2c03bb4299b2b154897bb0) 的集成版本引入。原有 SPDX 声明保留。GPL-2.0-only 文件的条款见 [许可证](licenses/GPL-2.0-only.txt)。`PandoraWLAN.cpp` 的适配来源在原文件注释中注明，适用 APSL-2.0，仓库的 [APSL 许可证](../../../LICENSES/APSL-2.0.txt)保留。`PeachRx.c` 保留 ISC 声明和原许可文字。`PeachMhiFirmware.c/.h` 标记 BSD-2-Clause-Patent，其条款见 [许可证](licenses/BSD-2-Clause-Patent.txt)。
