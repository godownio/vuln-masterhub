---
id: code-analysis-reverse-linux-ransomware-3des-per-file-key-4096-block-encrypt
title: Linux 勒索样本全盘加密：遍历 16 个目录、每文件随机 3 个 3DES 密钥、4096 字节分块 ECB 加密，跳过 grub 启动文件
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: linux-ransomware-3des-per-file-key-4096-block-encrypt
tags:
- linux
- ransomware
- 3des
- file-encryption
- malware-analysis
- reverse
- cryptanalysis
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1533
  verified_at: '2026-12-22T13:57:40+08:00'
  notes: 已对照原文核对：16 个目录、每文件随机 3 个 3DES 密钥、4096 字节分块 my_ecb_crypt 加密与原文一致，未含厂商/组织/IOC；原文图片未下载，依据正文文字核对
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-ransomware-3des-per-file-key-4096-block-encrypt/
draft: false
kb_aliases:
- Linux 勒索 3DES
- 每文件随机 3DES 密钥
- 4096 字节分块加密
- 16 目录加密
- crypt_all crypt_10mb crypt_1mb
- my_ecb_crypt 3DES
- KillDisk Linux 勒索加密
---

## 一句话结论

Linux 勒索样本（KillDisk 的 Linux 变种）以 `daemon(0, 0)` 后台化后，对 `/boot /bin /sbin /lib/security /lib64/security /usr/local/etc /etc /mnt /share /media /home` 与 `/usr /tmp /opt /var /root` 共 16 个目录递归遍历，遇到 GRUB 启动文件则跳过，其余文件由 `crypt_file` 调 `gen_key` 为每个文件随机生成 3 个密钥，按 4096 字节分块用三重 DES（3DES，`my_ecb_crypt`）加密，加密完成后重启并显示勒索信息；密钥逐文件随机，原文认为无解。

## 原理

- **守护进程化**：`main` 先 `daemon(0, 0)` 创建独立守护进程执行恶意代码。
- **两批目录**：两个加密函数分别覆盖 11 个目录（`/boot /bin /sbin /lib/security /lib64/security /usr/local/etc /etc /mnt /share /media /home`）与 5 个目录（`/usr /tmp /opt /var /root`），共 16 个目录。
- **遍历与跳过**：`bypass_dir` 做目录遍历，遇到 GRUB 启动项文件则跳过，不是启动文件才调用 `crypt_file`。
- **每文件随机三密钥**：`crypt_file` 先调 `gen_key` 生成 3 个密钥，原文明确指出「生成的三个密钥，对于每个文件来说都是随机生成的」。
- **4096 字节分块 + 3DES ECB**：每个文件内容按 4096 字节分块；`crypt_all`、`crypt_10mb`、`crypt_1mb` 三个加密函数最终都调用 `my_ecb_crypt`，原文据此判定算法为三重 DES（3DES），使用随机生成的 3 个密钥（函数名 `my_ecb_crypt` 表明为 ECB 模式）。
- **不可解密**：密钥逐文件随机，原文结论为「每个密钥都是随机生成的，所以无解」「就算你按照它上面的要求给了 BTC」也无法解密；原文未描述密钥保存或回传机制。
- **为何跳过 GRUB 文件**：加密范围含 `/boot`、`/etc`，但保留 GRUB 启动项文件，保证被篡改的 GRUB 菜单（勒索信息）重启后仍能正常引导显示。

## 触发条件

- 样本以 root 权限运行（需读写 `/boot`、`/etc`、`/usr`、`/var`、`/root` 等目录）。
- 目标为 Linux 主机，上述 16 个目录存在且所在分区可写。
- 加密完成后样本会重启系统（原文流程）。

## 利用步骤

1. `daemon(0, 0)` 转守护进程。
2. （配套）`print_bnr()` 篡改 GRUB 启动菜单显示勒索信息。
3. 第一个加密函数遍历 11 个目录：`/boot /bin /sbin /lib/security /lib64/security /usr/local/etc /etc /mnt /share /media /home`。
4. 第二个加密函数遍历 5 个目录：`/usr /tmp /opt /var /root`。
5. `bypass_dir` 递归遍历，跳过 GRUB 启动项文件，其余文件调用 `crypt_file`。
6. `crypt_file`：`gen_key` 生成 3 个随机密钥 → 按 4096 字节分块 → `crypt_all`/`crypt_10mb`/`crypt_1mb` → `my_ecb_crypt`（3DES）。
7. 加密完成后重启，bootloader 显示勒索信息。

## PoC

无 PoC：原文为样本逆向分析，未提供可直接运行的样本或脚本。按原文还原的关键行为：

```text
daemon(0, 0)
encrypt_dirs_1: /boot /bin /sbin /lib/security /lib64/security /usr/local/etc
                /etc /mnt /share /media /home
encrypt_dirs_2: /usr /tmp /opt /var /root

walk(path):
    if is_grub_boot_file(path): skip     # bypass_dir
    else: crypt_file(path)

crypt_file(path):
    keys = gen_key() x3                  # 每个文件随机 3 个密钥
    for block in chunks(path, 4096):
        my_ecb_crypt(block, keys)        # 3DES ECB
# crypt_all / crypt_10mb / crypt_1mb 最终都走 my_ecb_crypt
reboot
```

## 变体与关联

- 同一样本的 GRUB 启动菜单篡改：[[code-analysis-reverse-linux-ransomware-grub-menu-40custom-update-grub]]
- 同类勒索样本加密方案：[[code-analysis-reverse-windows-bettercallsaul-ransomware-aes-rsa-filename-registry-config]]、[[code-analysis-reverse-windows-cobain-ransomware-tls-callback-api-table-aes-encryption]]、[[code-analysis-reverse-windows-cryptnet-hybrid-encryption-rsa-wrapped-aes-key-iv]]。
- 3DES 识别与解密：[[code-analysis-reverse-des-3des-identification-decrypt]]
- 勒索行为链与应急：[[defense-incident-response-petya-variant-ransomware-behavior-chain]]、[[defense-incident-response-wannacry-behavior-chain-attack-mapping]]、[[defense-incident-response-ransomware-family-fingerprint-triage]]
- 变体：加密目录列表、算法（AES/ChaCha 等）与密钥管理方式随家族/变种变化；本样本为每文件随机密钥的 3DES，无可解密路径。

## 检测与防御

- 检测：上述 16 个目录在短时间内大量文件被改写、内容变为高熵；样本进程对这些目录的高频 open/read/write；GRUB 配置被改并执行 `update-grub`（配套勒索菜单）；重启后 bootloader 出现勒索信息。
- 防御：root 权限最小化；重要数据离线/异地备份；`/boot` 与系统目录只读/不可变（chattr +i）保护；用 auditd/inotify/EDR 监控大规模文件改写与高熵写入；文件完整性监控。
- 处置：保留样本与加密文件取证；由于密钥每文件随机，无备份时无法解密（原文亦指出支付赎金无解），只能从备份恢复或重装。
