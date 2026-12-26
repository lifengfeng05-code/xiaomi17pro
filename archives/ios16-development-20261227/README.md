# iOS 16 开发记录归档

本目录保留 Pandora 移植的开发观察和 USB 串口采集方法，供 iOS 27 移植参考。旧版镜像与构建环境不在此归档内。

- [进度与问题](progress.md)
- [串口观察统计](serial-observations.csv)
- [USB 实时采集脚本](tools/usbserial_capture.ps1)

统计来自已保存的部分串口记录，每行对应一个版本的最新捕获。字段为字节数和固定标记的匹配次数。日志可能不完整，标记出现也不能证明服务健康或网络可用。

原始日志可能包含设备和账户信息，保存在本机受限目录，没有上传。此归档不包含凭据、固件或设备分区内容。

## Windows USB 实时日志

1. 安装能识别设备 USB CDC 串口的 Windows 驱动，接好数据线。
2. 在 PowerShell 中进入本目录，运行以下命令。

```powershell
New-Item -ItemType Directory -Force .\logs | Out-Null
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\usbserial_capture.ps1 -Out .\logs\usb-live.bin -Seconds 600
```

脚本等待 USB VID 1209、PID 316D 对应的 COM 口，使用 115200 波特率并开启 DTR、RTS，持续写入原始字节。端口连接事件写入同名 .events 文件。设备重新出现时脚本会尝试重连。可用 Ctrl+C 提前停止。

此脚本只采集串口，不重启设备。不同 iOS 27 镜像若使用不同的 USB 标识，需要按实际设备标识调整脚本中的匹配条件。
