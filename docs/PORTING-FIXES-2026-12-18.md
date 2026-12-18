# 已使用的修复方法与工具

本页将近期 Pandora 移植中的方法、实测结果和边界集中记录。内核及镜像流程以仓库现有的 `xnu/`、`wsl/`、`tools/` 为基础，设备特定的路径与块位置在每轮启动前重新核验。

| 问题 | 处理方法 | 实测结果与边界 |
|---|---|---|
| iOS 服务等待 | 通过串口及线程栈先确认服务端和 Mach 服务名。FairPlay 相关同步请求由现有 [替代服务](../tools/fairplay/pandora_fairplayd.c)应答，使启动流程继续 | 成功到达欢迎界面和桌面。替代服务并未实现受保护的 FairPlay 功能 |
| Metal 客户端拒绝 | 核对 [官方适配脚本](../tools/metal/adapt_ios16.py)的客户端名单判断。OFF112W 在 `NativeAdrenoMetal.clients` 中加入 `SpringBoard`，保留 BackBoard 和测试客户端 | SpringBoard 获得 Metal 设备并曾进入桌面。随后仍有进程退出，尚未完全修复界面稳定性 |
| Wi-Fi 开关和扫描 | 逐层验证板级供电、PCIe 链路、SMMU/MSI、Peach 固件、Apple80211 接口与 en0。内核源码快照保留 [OFF111V](../porting/pandora/off111v/README.md) | 开放网络可以关联并取得 IPv4。受保护网络的 M3 未确认，5 GHz 仍不稳定 |
| SpringBoard 重启时 Metal 缓存报错 | 用串口定位到 `ShaderCache` 的 `ENOSPC`，再从安卓只读读取 HFS 卷头并对照根卷 1% 保留规则。OFF113X 启动时删除 11 个已备份的旧诊断日志，约 93.7 MiB | 清理动作已执行，但回安卓后卷头空闲仅 163.6 MiB，仍低于约 163.8 MiB 保留线；`ENOSPC` 再次出现。首次退出原因仍未知，需继续留空间并单独定位 |

## 可重复的排查流程

1. 对照 [官方仓库结构](../README.md)确认 XNU、设备补丁、预链接、TrustCache、ADT 和启动参数的输入。Mac VM 编译后复核内核 SHA256，再离线检查预链接组件与设备树。
2. 在安卓侧确认固定文件仍被钉住，核对完整 extents 和原始块读回哈希。按实际 extents 生成启动镜像，使用 `fastboot boot` 临时启动。固件包变更时只允许预期的条目变化。
3. 启动前运行现有 [USB 串口采集脚本](../tools/usbserial_capture.ps1)。它按 USB VID/PID 查找 COM 口，设置 DTR，保存原始字节和端口事件。本机通常显示为 COM3。采集时限仅结束主机记录，不代表手机的定时重启。
4. 返回安卓后用现有 [HFS 读取工具](../tools/ioslog_fetch.py)按目录读取所需 iOS 日志，不复制整张根镜像。先按本轮有效写入长度解析环形内核日志，避免把旧数据误认为本轮事件。
5. 用 [空间报告工具](../porting/pandora/tools/hfs_space_report.py)比较卷头空闲与普通进程保留线。需要清理时，用 [归档工具](../porting/pandora/tools/archive_old_traces.py)先逐个备份并复核，再用 [离线固件包工具](../porting/pandora/tools/rewrite_pack_cleanup.py)生成仅含已备份路径的清理清单。每次上机前再次只读复核目标文件。

以上工具不包含个人网络凭据或设备镜像。OFF113X 证明清理动作生效，但没有解决空间不足和锁屏循环；切勿把它当作完整修复。

