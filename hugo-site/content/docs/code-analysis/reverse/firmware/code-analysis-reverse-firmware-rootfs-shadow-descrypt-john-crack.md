---
id: code-analysis-reverse-firmware-rootfs-shadow-descrypt-john-crack
title: 固件 rootfs 的 /etc/shadow 提取与爆破：无 $id$ 前缀的 DES crypt 哈希用 john + rockyou 还原 root 弱口令
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: firmware-rootfs-shadow-descrypt-john-crack
tags:
- iot
- firmware
- shadow
- john
- password-cracking
- descrypt
- yaffs2
- credential
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1044
  verified_at: '2026-12-10T14:44:05+08:00'
  notes: 已对照原文与图5核对；shadow哈希aRDiHrJ0OkehM为DES crypt，john爆破得1234与原文一致
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-rootfs-shadow-descrypt-john-crack/
draft: false
kb_aliases:
- 固件 shadow 爆破
- DES crypt 哈希爆破
- aRDiHrJ0OkehM
- unyaffs 提取 rootfs
- john rockyou shadow
- 路由器 root 弱口令
---

## 一句话结论

从厂商固件包解出的 rootfs 中可直接读取 `/etc/shadow`；其中形如 13 字符、无 `$id$` 前缀的哈希是传统 DES crypt，用 `john --wordlist=rockyou.txt` 即可在秒级还原弱口令（本例 root 口令被还原为 `1234`）。拿到设备账户口令后，可在设备开放 telnet/SSH/控制台时直接登录，或用于撞其他管理面。

## 原理

- **固件即凭证库**：设备 rootfs 完整包含 `/etc/passwd`、`/etc/shadow`、服务配置与二进制；厂商固件包通常公开可下载，离线分析即可获得所有账户哈希，不接触设备。
- **哈希格式判断**：shadow 第二字段 `aRDiHrJ0OkehM` 只有 13 个字符且没有 `$1$/$5$/$6$` 前缀，属于传统 Unix DES crypt（`crypt(3)`，2 字符 salt + 11 字符密文）；DES crypt 只使用口令前 8 字符且算法快，弱口令字典命中极快。若为 `$6$`（SHA-512）则用 `--format=sha512crypt` 或 hashcat `-m 1800`，`$5$` 用 `-m 7400`。
- **提取步骤**：解包固件（本例 YAFFS2 用 `unyaffs`），`cat etc/shadow` 得到哈希；用 `grep root | cut -d: -f2` 只取哈希字段交给 john，john 会自动识别 descrypt。
- **为什么有效**：嵌入式设备默认口令常被设为极弱值（本例 `1234`）；只要设备暴露 telnet/SSH/串口或 Web 管理认证，口令即为可用凭据。
- **边界**：如果哈希是强算法+强口令则爆破不可行；本卡演示的是 DES crypt + 字典弱口令路径，原文已完成爆破（得到 1234），但未在真实设备上演示登录。

## 触发条件

- 攻击者可获取目标固件镜像（官网下载包、升级包、或任意文件读取/备份泄漏的 rootfs）。
- rootfs 中 `/etc/shadow` 可读（固件内文件始终可读，或设备侧通过漏洞读取）。
- 设备账户口令为弱口令，或在字典覆盖范围内。
- 设备对攻击者开放可用该账户登录的入口（telnet/SSH/Web/串口）。

## 利用步骤

1. 解包固件包，提取 rootfs（本例 `unyaffs 2K-mdm-image-mdm9625.yaffs2 rootfs/`；注意在支持符号链接的本地文件系统解包，VMware 共享目录会因 `Can't create symlink` 失败）。
2. 读取 shadow：`cat rootfs/etc/shadow`，确认哈希算法（无 `$id$` 前缀即 DES crypt）。
3. 提取哈希：`grep root rootfs/etc/shadow | cut -d: -f2 > root.hash`。
4. 字典爆破：`john --wordlist=/usr/share/wordlists/rockyou.txt root.hash`（Kali 自带；rockyou.txt.gz 需先 `gzip -d`）。
5. 用还原出的口令尝试登录设备暴露的 telnet/SSH/Web 管理面（授权范围内）；结合设备后门/默认 admin 账户等入口验证影响。
6. 记录哈希、工具输出与登录证据；测试后清理。

## PoC

```bash
# 1) 解包 YAFFS2 rootfs（在本地 ext4 路径下，避免共享目录不支持 symlink）
unyaffs 2K-mdm-image-mdm9625.yaffs2 ~/DWR-932/rootfs/

# 2) 提取 root 哈希
grep root ~/DWR-932/rootfs/etc/shadow | cut -d: -f2 > root.hash
# 内容示例：aRDiHrJ0OkehM   （13 字符 = 传统 DES crypt）

# 3) john 字典爆破
gzip -d /usr/share/wordlists/rockyou.txt.gz
john --wordlist=/usr/share/wordlists/rockyou.txt root.hash
# 输出示例：1234 (?)  —— 即 root 口令
```

## 变体与关联

- 与 [[iot-hardware-zkteco-emmc-dump-binwalk-shadow-ssh]] 对比：该卡通过物理拆读 eMMC 获取 rootfs、破解 `$6$` 哈希后 SSH 登录；本卡从公开固件包/rootfs 获取 shadow，针对传统 DES crypt，获取途径与哈希类型均不同，可并存为"固件侧离线取凭据"与"硬件侧取凭据"两条路线。
- 与 [[code-analysis-reverse-firmware-openssl-salted-extract-dictionary-bruteforce]] 同属对固件内受保护数据做字典攻击，但目标分别是加密镜像与账户哈希。
- 变体：若 shadow 为 `$1$`/`$5$`/`$6$`，john 会自动识别；批量固件审计可写脚本对多份 shadow 统一跑 john，并用规则（`--rules`）扩展字典。

## 检测与防御

- 检测：设备账户使用弱口令（离线审计 shadow 即可发现）；设备暴露 telnet/SSH 到不可信网络；固件中 rootfs 含默认口令哈希。
- 防御：出厂账户使用强随机口令并首次登录强制修改；禁用 telnet，SSH 仅限管理网段；固件包避免公开可下载完整 rootfs 或对其加密/签名；对 shadow 使用强算法（SHA-512/yescrypt）+ 足够强度口令。
