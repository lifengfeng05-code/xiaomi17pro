# Pandora 实验工具

这些脚本配合仓库已有的 `tools/ioslog_fetch.py`、`tools/pinfile`、`tools/usbserial_capture.ps1` 使用。前两个脚本在安卓侧通过 `pinfile rawreadat` 只读访问已钉住的 iOS 根卷。第三个脚本只在电脑上修改固件包字节。它们都不会启动手机或删除手机文件。

## 检查 HFS 根卷空间

先确认安卓已启动、ADB 可访问该设备，且手机上的 `pinfile` 与根卷固定文件已准备好。

```powershell
python porting/pandora/tools/hfs_space_report.py --adb adb --image /data/local/tmp/iosroot3.img --catalog
```

多个设备同时连接时加 `--serial`。`--json` 便于保存测量结果。卷头空闲与 HFS 根卷保留线的差值只是普通进程可用空间估计，运行时还可能受尚未写回的分配、配额或挂载方式影响。

## 归档旧诊断文件

`--archive` 在电脑新建一个目录，逐个读取符合 `Persist/*.tracev3` 命名规则的较旧文件，保存 SHA256、目录 ID 和分配大小。默认保留最新 12 个，最多归档 96 MiB。归档完成后，再用 `--verify` 复核手机和电脑的文件。

```powershell
python porting/pandora/tools/archive_old_traces.py --archive --out local-trace-archive --adb adb --image /data/local/tmp/iosroot3.img
python porting/pandora/tools/archive_old_traces.py --verify --out local-trace-archive --adb adb --image /data/local/tmp/iosroot3.img
```

`--retain` 和 `--max-mib` 可以调整选择范围。任何系统继续写入或轮换文件后，复核可能失败，届时应重新只读检查。`local-trace-archive/` 是设备数据，不要提交到公开仓库。

## 离线生成清理包

输入包必须是 `PANDFW01` 格式的 64 MiB 包。先人工核对输入包 SHA256。脚本读取归档目录的 `manifest.json`，确认每份电脑备份的哈希，只替换 `files.txt` 内的旧清理动作，并写出新的包及哈希。它不会向手机写入。

```powershell
python porting/pandora/tools/rewrite_pack_cleanup.py --input old-pack.img --input-sha256 EXPECTED_SHA256 --archive local-trace-archive --output new-pack.img
```

设备端的固定文件创建、块位置核验、镜像生成和临时启动继续使用本项目原有流程。清理动作会在启动时从可写 iOS 根卷删除清单路径，生成包本身不执行清理。
