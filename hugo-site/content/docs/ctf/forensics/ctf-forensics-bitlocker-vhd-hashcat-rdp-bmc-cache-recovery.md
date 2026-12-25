---
id: ctf-forensics-bitlocker-vhd-hashcat-rdp-bmc-cache-recovery
title: BitLocker VHD 取证链 + RDP 位图缓存恢复：bitlocker2john/hashcat 哈希爆破解 VHD，bmc 缓存还原远程桌面画面取证
type: scenario
domain: ctf
path: ctf/forensics
technique: bitlocker-vhd-hashcat-rdp-bmc-cache-recovery
tags:
- ctf
- forensics
- bitlocker
- veracrypt
- hashcat
- rdp
- bitmap-cache
- bmc
- disk-image
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V867
  verified_at: '2026-11-16T16:31:41+08:00'
  notes: 已对照 9981 Disk 段核对：.vera 文件名提示得 pvd、7z 头 37 7A BC AF、改 .vhd、bitlocker2john -i gooood.vhd、hashcat -m 22100 爆出 abcd1234、DiskGenius 隐藏分区回收站 hint 3389、bmc 缓存 base64 cmRwY2FjaGUtYm1j 解出 flag{rdpcache-bmc}；已把 flag 表述改为 flag{rdpcache-bmc}。该题截图在原文为外链 webp 未本地抓取，按正文核对；未实际复现
url: /docs/ctf/forensics/ctf-forensics-bitlocker-vhd-hashcat-rdp-bmc-cache-recovery/
draft: false
kb_aliases:
- bitlocker2john -m 22100
- BitLocker VHD 爆破
- RDP bmc 缓存恢复
- bmc-tool 取证
- RDP 位图缓存
---

## 一句话结论

拿到加密容器/磁盘镜像时，先用 VeraCrypt（弱提示口令）挂载外层、7z 解出内层 VHD，再用 `bitlocker2john -i <vhd>` 提取 BitLocker User Password hash、`hashcat -m 22100` 离线爆破弱口令解密分区；若线索指向远程桌面，还能从 RDP 的 bitmap cache（.bmc）文件中用 bmc-tool/BMC Viewer 还原历史屏幕图像，直接读到 flag。

## 原理

- **外层容器**：VeraCrypt 容器的密码可由文件名中的弱提示（键盘位移、谐音、场景提示）猜解；挂载时占用一个未使用的卷标识（volume slot）即可读取内部文件，无需破坏原文件。
- **内层 VHD 与 BitLocker**：`file`/文件头（如 `37 7A BC AF` 为 7z）识别压缩包并解出磁盘镜像；镜像识别为 Windows 分区后改后缀为 `.vhd`，若被 BitLocker 加密，`bitlocker2john` 可从镜像的 FVEK/VMK 元数据中提取可离线校验的 hash（User Password / Recovery Password 两类）。
- **hashcat 模式**：BitLocker 的 User Password hash 对应 `-m 22100`，用弱口令字典离线爆破；恢复密码（48 位数字）对应 `-m 22101`。校验只依赖镜像元数据，明文口令恢复后即可解锁。
- **RDP 位图缓存**：RDP 默认启用位图缓存（Bitmap Cache），把屏幕更新块写入 `bmc` 缓存文件。bmc-tool/BMC Viewer 能解析缓存并把历史位图块还原成图像——即使原主机已不可用，缓存仍保留了用户当时的屏幕内容（hint 中给出 3389 即指向该路径）。
- **为什么取证可行**：加密只保护在线/离线磁盘内容，弱口令可被离线爆破；RDP 缓存属于客户端侧残留数据，不随会话结束清除，且常未加密。

## 触发条件

- 拿到 VeraCrypt 容器/压缩包/磁盘镜像等离线介质，且存在弱口令或可猜提示。
- 镜像为 BitLocker 加密的 VHD/分区，攻击者能提取元数据（不需要解锁）。
- 取证场景中存在 Windows 主机/客户端的 RDP 使用痕迹与 bmc 缓存文件。
- 有可用的字典或已知口令线索。

## 利用步骤

1. 识别外层容器：按文件头/扩展名判断 VeraCrypt 容器，结合文件名提示猜密码，用任意未占用卷标识挂载。
2. 解出内层文件：识别 7z（`37 7A BC AF`）、zip 等并解压；对无法直接识别的镜像用 `file`/010 Editor 查看分区特征。
3. 改后缀为 `.vhd` 并确认 BitLocker 加密；`bitlocker2john -i gooood.vhd` 提取 hash，把 User Password hash 存为 hash.txt。
4. 用弱口令字典 `hashcat -m 22100 hash.txt passwd.txt --show` 爆破；恢复密码用 `-m 22101`。
5. 用得到的口令解密/挂载分区（如 DiskGenius、dislocker），检查隐藏分区、回收站等位置获取 hint 与附件。
6. 若 hint 指向 RDP（3389），收集 `.bmc` 缓存文件，用 bmc-tool/BMC Viewer 还原图像读取 flag。

## PoC

```bash
# 1) 提取 BitLocker hash 并爆破 User Password
bitlocker2john -i gooood.vhd > bl_hash.txt
hashcat -m 22100 bl_hash.txt passwd.txt --show

# 2) 用得到的口令解锁/挂载（示例：dislocker）
dislocker -V gooood.vhd -u<password> /mnt/dislocker
```

```text
# 3) RDP bitmap cache 还原
bmc-tool <cache.bmc> <output_dir>     # 或 BMC Viewer 打开缓存文件导出图像
```

样例中从 bmc 缓存还原的屏幕内容 base64 为 `cmRwY2FjaGUtYm1j`，解码得到 `rdpcache-bmc`，最终 flag 为 `flag{rdpcache-bmc}`。

## 变体与关联

- **BitLocker 其它入口**：`bitlocker2john` 也支持从内存镜像/分区中提取 recovery password hash；得到恢复密码可用 `dislocker` 带 `--recovery-password` 解锁。
- **压缩包相关**：ZIP 伪加密/明文攻击、CRC32 碰撞与 Vim swap 恢复等同一 CTF 取证链见 [[ctf-misc-zip-local-header-repair-pseudo-encryption]]、[[pentest-recon-vim-swap-file-source-recovery]]。
- **RDP 取证其它面**：RDP 流量解密与输入还原见 [[defense-forensics-rdp-pfx-tls-decrypt-scancode-replay]]；本卡关注客户端位图缓存残留。
- **边界**：BitLocker 使用 TPM+PIN/强口令时离线爆破不可行；bmc 缓存可能被清理策略清除，且格式随 RDP 版本变化。

## 检测与防御

- **加密强度**：BitLocker 使用 TPM+PIN 或高强度恢复密码，避免可离线爆破的弱口令；VeraCrypt 容器使用强口令并避免在文件名中泄露提示。
- **终端策略**：通过组策略/注册表禁用或缩短 RDP 位图缓存保留（`DisableBitmapCache`），退出时清理缓存；对共享/取证敏感主机启用磁盘与交换文件加密。
- **取证意识**：处置失窃终端时优先镜像并提取 bmc、回收站、swap/hiberfil 等残留；防守方应把 RDP 缓存视为潜在数据泄露面。
