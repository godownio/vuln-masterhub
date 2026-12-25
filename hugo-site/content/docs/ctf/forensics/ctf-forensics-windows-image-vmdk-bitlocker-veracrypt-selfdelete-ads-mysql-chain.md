---
id: ctf-forensics-windows-image-vmdk-bitlocker-veracrypt-selfdelete-ads-mysql-chain
title: Windows 镜像取证链：VMDK 头 KDMV 修复 + Windows Ink 便签 Sketchpad 泄露 BitLocker 密码 + 启动脚本自删 VeraCrypt 容器 + NTFS ADS 藏 zip 密码 + MySQL auth_secret base64 藏 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: windows-image-vmdk-bitlocker-veracrypt-ads-mysql-forensics-chain
tags:
- ctf
- forensics
- windows
- vmdk
- bitlocker
- veracrypt
- ntfs-ads
- eth-keyfile
- mysql
- base64
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1286
  verified_at: '2026-12-15T05:07:21+08:00'
  notes: 已对照原文与图18-43核对：WinAES 123456→VMDK 头修复（0x0 为 i_love_kdmv，改回 KDMV）→headers/i_love_kdmv 登录→Sketchpad bitlocker linj920623!@#→eth_keyfile nevada→V3Ra1sSe3ure2333→.windows 自删脚本→ADS k3y.txt F1a9ZiPInD6TABaSE→MySQL auth_secret base64→flag.zip 全链与原文一致；已按图22/23更正 i_love_kdmv 所在偏移为 0x0（原误写 0x100）。未本机复跑。
url: /docs/ctf/forensics/ctf-forensics-windows-image-vmdk-bitlocker-veracrypt-selfdelete-ads-mysql-chain/
draft: false
kb_aliases:
- VMDK 头部修复 取证
- Windows Ink Sketchpad bitlocker
- 启动脚本自删除 vera 隐藏容器
- NTFS ADS dir /r notepad 读取
- eth_keyfile 字典爆破 钱包
- MySQL auth_secret base64 藏 zip
---

## 一句话结论

一条纯 Windows 镜像取证的链路：`WinAES` 用最弱口令 `123456` 解开 AES-256 的 `recovered.bin`，把被改过的 vmdk 头部 magic 修回 `KDMV` 后用 VMware 挂载；登录密码提示 `headers` 对应 vmdk 头部的 `i_love_kdmv`；桌面便签指向 Windows Ink Workspace 的 Sketchpad，里面写着 BitLocker 密码；解开加密盘得到以太坊 keystore + 字典，`eth_keyfile` 爆破出 `nevada`，私钥内容提示 VeraCrypt 口令；容器 `.mylife.vera` 被启动脚本开机自删，从取证工具/缓存恢复后用 VeraCrypt 挂载；容器里少一个文件，用 `dir /r` 查出 NTFS 交换数据流 `xxx.jpg:k3y.txt:$DATA`，`notepad` 读出 zip 密码；最后在 phpStudy 的 MySQL 里对比 `.sql` 备份发现 `tencent.auth_secret` 多出的 base64 记录，解码即 flag 的 zip。

## 原理

- **WinAES + 最弱口令**：officer 提示“AES-256 加密，密钥是世界上最常用最弱的”，按当年最常用密码排行取 `123456` 解密 `recovered.bin`。
- **VMDK 头部 magic 被改**：解密文件原为 `linj.vmdk`，0x0 处 magic 被换成别的（原文图 22 显示 0x0 是字符串 `i_love_kdmv`，正常 vmdk sparse 头应为 `KDMV`），参考正常 vmdk 头部改回即可挂载；`i_love_kdmv` 既提示 magic 又正好回应系统登录的 `Password hint: headers`。
- **Windows Ink Workspace（Sketchpad）**：Win10 的便签/Win+W 里的 Sketchpad 会保存手写文本；桌面便签“我删了重要钥匙，怎么找到我”暗指便签本身——Sketchpad 里写着 bitlock 与其密码 `linj920623!@#`，用它解 BitLocker 卷。
- **eth keystore 字典爆破**：BitLocker 卷里 `UTC--...--<addr>` 是以太坊 keystore（scrypt 加密 JSON），`eth_keyfile.decode_keyfile_json(wallet, password)` 遍历 `ethpass.dict` 命中 `nevada`，解出的私钥/备注字符串即 VeraCrypt 口令 `V3Ra1sSe3ure2333`。
- **自删除启动脚本隐藏容器**：`C:\Windows\System32\GroupPolicy\Machine\Scripts\Startup\.windows` 里有 `attrib -h C:\CloudMusic\*.vera` + `del C:\CloudMusic\*.vera`，开机删掉 VeraCrypt 容器 `.mylife.vera`；VMware 里看不到，但取证工具（取证大师）/系统缓存可恢复。
- **NTFS 交换数据流（ADS）**：VeraCrypt 里 `readme.txt` 说 185 个文件、183 张是生活照，实际只看到 184 个；用 `dir /r` 列出 ADS `528274475768683480.jpg:k3y.txt:$DATA`，`notepad 528274475768683480.jpg:k3y.txt` 直接读出 `F1a9ZiPInD6TABaSE`。
- **MySQL 里的额外数据**：phpStudy + Navicat 启动 MySQL，与加密盘 `gambling` 目录里的 `.sql` 备份比对，发现 `tencent` 库多出表 `auth_secret`，`file` 字段是 base64；解码得 zip，压缩包注释要密码——用 ADS 里的 `F1a9ZiPInD6TABaSE` 解开 `flag.txt`。

## 触发条件

- CTF/取证场景：给出 `from-officer.txt`、`recovered.bin`、`WinAES` 等初始文件，需要多工具（取证大师、VMware、VeraCrypt、Navicat）链式取证。
- 线索一环套一环（文件头/便签/私钥字符串/readme 数字/数据库 diff）。

## 利用步骤

1. 读 `from-officer.txt`，查“最常用密码”得 `123456`，用 WinAES 解 `recovered.bin` → `recovered.bin.decrypted`。
2. 看文件头，把 0x0 处被改写的 magic 改回 `KDMV`（原文该处是 `i_love_kdmv`）；VMware 挂载。
3. 系统登录：提示 `headers` → 用 `i_love_kdmv` 登录。
4. Win+W → Sketchpad 里得 bitlocker 密码 `linj920623!@#`；解锁 BitLocker 盘。
5. 在 `backup` 里发现 `ethpass.dict` + eth keystore；`python eth_keyfile` 遍历字典 → `nevada` → `VeraCrypt Pass: V3Ra1sSe3ure2333`。
6. 查启动项 `...\GroupPolicy\Machine\Scripts\Startup\.windows`（`del C:\CloudMusic\*.vera`），从取证工具/缓存恢复 `.mylife.vera`，VeraCrypt 用上一步口令挂载。
7. 对比 `readme.txt` 声称 185 而可见 184 → `dir /r` 发现 ADS `xxx.jpg:k3y.txt:$DATA`，`notepad` 读得 `F1a9ZiPInD6TABaSE`。
8. 启动 phpStudy/Navicat，比较 `tencent` 库与 `.sql` 备份，导出 `auth_secret.file` base64 → zip → 用上一步密码解出 flag。

## PoC

原文给出的两个脚本片段：

```python
import eth_keyfile, json
fp = open('ethpass.dict', 'r')
wallet = json.loads(open('UTC--2019-07-09T21-31-39.077Z--266ed8970d4713e8f2701cbe137bda2711b78d57', 'r').read())
while True:
    password = fp.readline().strip().encode('ascii')
    try:
        result = eth_keyfile.decode_keyfile_json(wallet, password)
    except:
        continue
    print(password); print(result); break
```

```cmd
dir /r
notepad 528274475768683480.jpg:k3y.txt
```

## 变体与关联

- **关联**：[[ctf-forensics-ntfs-mft-slack-ads-flag-segments]]（NTFS 元数据/MFT slack/ADS 恢复）、[[ctf-forensics-bitlocker-fvek-memory-dislocker-mount]]（BitLocker FVEK 内存解密）、[[ctf-forensics-bitlocker-vhd-hashcat-rdp-bmc-cache-recovery]]。
- **变体**：VeraCrypt 容器可被“启动脚本自删/隐藏属性”遮盖，需取证工具或卷影/缓存恢复；ADS 也可用 PowerShell `Get-Content -Stream` 等读。
- **边界**：仅限取证题；线索链条依赖每步刻意留下的提示。

## 检测与防御

- 防御：重要容器/密钥不要放在可被 `del` 的路径；BitLocker/VeraCrypt 口令不要写在便签/Sketchpad 中；启动脚本和计划任务要审计。
- 取证检测：查 `GroupPolicy\...\Startup` 自删除脚本、`dir /r` / `Get-Item -Stream *` 列 ADS、检查 keystore 与常见字典命中、数据库与备份文件差异。
