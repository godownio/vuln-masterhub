---
id: binary-pwn-sandbox-escape-virtualbox-nat-tftp-backslash-dir-traversal
title: VirtualBox NAT TFTP Server 目录遍历（CVE-2019-2553）：../ 校验假设 POSIX 路径，Windows 宿主机被反斜杠绕过，Guest 读宿主机文件
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: virtualbox-nat-tftp-backslash-directory-traversal
tags:
- virtualbox
- hypervisor
- vm-escape
- sandbox-escape
- tftp
- slirp
- directory-traversal
- windows
- backslash
- info-leak
- cve
cve:
- CVE-2019-2553
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1293
  verified_at: '2026-12-15T06:40:07+08:00'
  notes: 已对照原文核对（无图）：CVE-2019-2553 反斜杠目录遍历、tftpSecurityFilenameCheck 与 CVE-2019-2552 blksize 堆溢出片段均一致；CVE-2019-2552 仅崩溃原语按规则未建卡；dedup 全 new/related；path binary/pwn/sandbox-escape、domain=binary；无赛事名；无 sources 字段。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-virtualbox-nat-tftp-backslash-dir-traversal/
draft: false
kb_aliases:
- CVE-2019-2553
- VirtualBox TFTP 目录遍历
- VirtualBox NAT TFTP
- tftpSecurityFilenameCheck 绕过
- 反斜杠绕过 ../ 检查
- guest 读 host 文件
- VirtualBox 信息泄露
---

## 一句话结论

VirtualBox 默认 NAT 配置会在 `10.0.2.4:69` 跑一个只读 TFTP 服务器（支持 PXE 引导），它沿用 QEMU slirp 的 `tftpSecurityFilenameCheck()` 只拦 `../` 前缀、`/../` 子串和结尾 `/`——这套判断假设 POSIX 路径分隔符；在 Windows 宿主机上 `\` 同样是目录分隔符，guest 用 `..\..\..\...` 构造 TFTP RRQ 文件名即可绕过校验，读取 VirtualBox 进程权限可访问的宿主机任意文件（默认 TFTP 根目录 `C:\Users\<user>\.VirtualBox\TFTP`）。无需特权用户操作、无需 Guest Additions，默认配置可触发。

## 原理

- **NAT 里的 TFTP 服务**：VirtualBox NAT 网络（slirp）在 `10.0.2.4` 提供只读 TFTP 服务器（PXE 引导用），代码在 `src/VBox/Devices/Network/slirp/tftp.c`，基于 QEMU 的 `slirp/tftp.c`。
- **文件名校验只有 POSIX 视角**：
  ```c
  cbSessionFilename = RTStrNLen(pcTftpSession->pszFilename, TFTP_FILENAME_MAX);
  if (   !RTStrNCmp(pcTftpSession->pszFilename, "../", 3)
      || (pcTftpSession->pszFilename[cbSessionFilename - 1] == '/')
      ||  RTStrStr(pcTftpSession->pszFilename, "/../"))
      rc = VERR_FILE_NOT_FOUND;
  ```
  三条规则：以 `../` 开头、以 `/` 结尾、包含 `/../`。QEMU 这份代码是给 Linux 主机准备的（分隔符只有 `/`），VirtualBox 放到 Windows 主机后没适配。
- **Windows 上 '\' 即目录分隔符**：`..\..\..\Windows\win.ini` 这串里没有 `/`，三条规则全部落空；而文件路径交给 Windows API（`RTFileOpen`/`RTFileRead`）时 `\` 被当作分隔符正常解析，于是从 TFTP 根目录逐级上翻到盘根下去读任意可读文件。
- **谁来读**：文件读取发生在 VirtualBox 进程上下文，面向上传文件的权限即 VirtualBox 用户（宿主机用户）的权限——guest 内部（无论是否有 root）都能通过 `10.0.2.4` 网络访问，属于虚拟机→宿主机的边界跨越 / 信息泄露。
- **影响提升链**：可与同 TFTP 服务的堆溢出（CVE-2019-2552，blksize > MTU）结合：开启共享文件夹时 guest 能先在宿主机放入任意内容的文件，再用目录遍历读回该文件触发受控堆溢出。

## 触发条件

- VirtualBox 使用默认 NAT 网络模式（TFTP 服务在 `10.0.2.4:69` 默认开启，PXE 引导用），guest 能发 UDP/69 到 10.0.2.4（默认即可）。
- 宿主机是 Windows（`\` 是合法路径分隔符）——Linux 宿主机下该检查成立，不适用。
- 无需 Guest Additions、无需宿主机用户交互。
- 目标宿主机文件对 VirtualBox 进程用户可读。

## 利用步骤

1. 在 guest 中确认 TFTP 服务可达：`tftp 10.0.2.4 69`（或 `atftp`/脚本直接发 RRQ）。
2. 构造含反斜杠的穿越路径：从 TFTP 根（`C:\Users\<user>\.VirtualBox\TFTP`）向上翻到盘根（如 4~5 个 `..\`）再指向目标文件，例如 `..\..\..\..\..\Windows\win.ini`；用 TFTP 读请求（mode octet）拉取。
3. 将文件内容读回 guest，确认了宿主文件被读取；换成 `Users\<user>\...` 下敏感文件逐读。
4. （结合）若开启共享文件夹：guest 先写一个有任意内容的文件到共享目录（宿主机可见），再以 `blksize` 选项（>MTU 值，CVE-2019-2552）经穿越路径读取该文件，触发带可控数据的堆溢出。

## PoC

```
# guest 内（atftp 示例；路径为 Windows 反斜杠穿越串）
guest@vm:~$ atftp --trace --verbose --option "blksize 512" --get \
  -r '..\..\..\..\..\Windows\win.ini' -l win.ini 10.0.2.4

# 等价 TFTP RRQ：filename = "..\..\..\..\..\Windows\win.ini", mode = octet
```

## 变体与关联

- **CVE-2019-2552（同 TFTP 服务堆溢出）**：`tftpSessionOptionParse` 只检查 `OptionBlkSize.u64Value > UINT16_MAX` 报错，`tftpReadDataBlock` 用 `uint16_t u16BlkSize` 直接 `RTFileRead(hSessionFile, pu8Data, u16BlkSize, &cbRead)`，blksize 设大（>MTU）时读入超出 `pu8Data` 缓冲的字节造成堆溢出（原文在 Linux 宿主机用 `blksize 65535` 读 `~/.config/VirtualBox/TFTP` 下 65535 字节文件复现 SIGSEGV，寄存器被 0x41414141 填充）。原文未继续做 RCE；可与本卡目录遍历结合做受控数据溢出。
- **QEMU slirp 同源代码**：相同 `tftpSecurityFilenameCheck` 逻辑，但 Linux 主机下 `\` 非分隔符，不成立；Windows 版 QEMU 若同样逻辑亦可能适用（未验证）。
- 相关沙箱逃逸/VM 逃逸卡：VirtualBox SCSI/vboxscsi、VMware 等（见同目录）。

## 检测与防御

- 升级 VirtualBox 到修复版本（CVE-2019-2553）。
- 宿主机尽量不用 Windows 承载不受信任的 guest；或禁用 NAT TFTP / 不把 NAT 当作隔离边界。
- 审计 guest→10.0.2.4:69 的 TFTP 请求文件名中是否出现 `\`、`..`；监控 VirtualBox 进程读取异常路径（位于 TFTP 根之外）。
- 若需 PXE，限制 NAT TFTP 只服务已知目录/文件名白名单并规避 Windows 路径分隔符统一化。
