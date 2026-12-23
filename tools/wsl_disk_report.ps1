param(
    [Parameter(Mandatory = $true)]
    [string]$VhdxPath
)

$ErrorActionPreference = 'Stop'
$file = Get-Item -LiteralPath $VhdxPath
if ($file.PSIsContainer) {
    throw 'VhdxPath must point to a file.'
}

if (-not ('WslDiskReportNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class WslDiskReportNative {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetCompressedFileSizeW(string path, out uint high);

    public static ulong AllocatedBytes(string path) {
        uint high;
        uint low = GetCompressedFileSizeW(path, out high);
        int error = Marshal.GetLastWin32Error();
        if (low == UInt32.MaxValue && error != 0)
            throw new Win32Exception(error);
        return ((ulong)high << 32) | low;
    }
}
'@
}

$allocated = [WslDiskReportNative]::AllocatedBytes($file.FullName)
[pscustomobject]@{
    File         = $file.FullName
    LogicalGiB   = [math]::Round($file.Length / 1GB, 2)
    AllocatedGiB = [math]::Round($allocated / 1GB, 2)
}
