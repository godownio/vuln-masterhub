---
id: ctf-forensics-huawei-backup-images0-enc-kobackupdec
title: 华为手机备份解密：内存镜像定位自解压备份包，kobackupdec 用改造后的口令解 images0.tar.enc 取图片 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: huawei-backup-images0-enc-kobackupdec-memory
tags:
- ctf
- forensics
- memory
- volatility
- huawei
- backup
- encryption
- mobile
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V881
  verified_at: '2026-11-17T00:41:01+08:00'
  notes: 已对照原文与 05-08 图核对 filescan 定位 HUAWEI 备份自解压 exe、dumpfiles -Q 0x7d8c7d10 -n、改后缀解压得 info.xml+images0.tar.enc、kobackupdec 以去空格换下划线的口令解密（version 3，输出目录须不存在）并读出图片 flag；PoC 未复跑。
url: /docs/ctf/forensics/ctf-forensics-huawei-backup-images0-enc-kobackupdec/
draft: false
kb_aliases:
- 华为手机备份解密
- images0.tar.enc
- kobackupdec
- 手机备份内存取证
- HUAWEI P40 备份
---

## 一句话结论

Windows 内存镜像里残留手机助手的备份文件时，可用 `filescan` 按手机品牌关键词定位自解压备份包、`dumpfiles` 导出后改后缀解包，得到华为备份目录（`info.xml` + `images0.tar.enc`），再用 `kobackupdec` 以备份口令解密加密 tar，解出图片等文件并从图中读取 flag；本题口令为上一题 flag 将空格替换为下划线后的字符串。

## 原理

- **备份文件的驻留**：手机助手/备份工具在 PC 上生成备份后，文件对象与部分内容会驻留在内存镜像中；`filescan` 按文件名枚举，可用手机品牌名（如 HUAWEI）或备份目录名作为关键词快速定位。
- **自解压备份包**：华为手机助手导出的备份常被打包成自解压 exe（文件名形如 `<品牌型号>_<日期> <时间>.exe`），`dumpfiles` 导出后扩展名可能丢失，改回 `.exe` 双击即可解压，或用 7z 等工具按自解压格式提取。
- **华为备份结构**：解包后得到备份目录，内含 `info.xml`（备份元数据，未加密）与 `images0.tar.enc` 等加密数据文件；`kobackupdec` 解析 `info.xml` 与加密头，按备份口令派生密钥并解密各 tar 文件（本例备份版本为 3）。
- **口令来源与变形**：备份口令通常由题目/取证线索给出，需按备份工具的限制或提示做变换（本例把 flag 中的空格替换为下划线）；口令错误时解密会失败或输出乱码。
- **工具参数约束**：`kobackupdec` 的备份路径必须指向包含 `info.xml` 的目录，目标输出目录必须不存在，否则程序报错退出。

## 触发条件

- 已获得 Windows 内存镜像，且目标用户曾用手机助手备份过手机数据。
- `filescan` 能找到备份相关文件对象；`dumpfiles` 能导出完整或大部分内容。
- 知道/能推导备份口令（如来自前一题答案、便签、聊天记录等），并允许做提示的字符变换。

## 利用步骤

1. `imageinfo` 确定 profile，`pslist` 验证后运行 `filescan`。
2. 用手机品牌/型号关键词过滤文件对象，记录备份包（如 `HUAWEI P40_2021-aa-bb xx.yy.zz.exe`）的偏移。
3. `dumpfiles -Q <offset> -n --dump-dir=./` 导出；对较大的导出文件改后缀为 `.exe`（或按文件头识别自解压格式）并解压。
4. 在解压目录中找到包含 `info.xml` 的华为备份目录，确认存在 `images0.tar.enc` 等加密文件。
5. 按线索构造口令（本例把上一题 flag 的空格换成下划线），运行 `python3 kobackupdec.py -vvv <password> <包含info.xml的备份目录> <不存在的输出目录>`。
6. 在输出目录中查看解密出的 `images0.tar` 内容（Pictures 等），打开图片/文件读取 flag；记录命令与输出作为证据。

## PoC

```bash
# 1) 内存镜像中按品牌关键词找备份包
volatility_2.6_win64_standalone.exe -f Target.vmem --profile=Win7SP1x64 \
  filescan | grep -i HUAWEI

# 2) 导出文件对象（-n 按建议文件名保存）
volatility_2.6_win64_standalone.exe -f Target.vmem --profile=Win7SP1x64 \
  dumpfiles -Q 0x000000007d8c7d10 -n --dump-dir=./

# 3) 导出文件改后缀为 .exe 后解压，得到备份目录（含 info.xml）

# 4) 用备份口令解密华为备份（空格换下划线）
python3 kobackupdec.py -vvv W31C0M3_T0_THiS_34SY_F0R3NSiCX \
  "HUAWEI P40_2021-aa-bb xx.yy.zz" D:\qqq
```

## 变体与关联

- 变体：备份未加密（仅有 tar）时可直接解包；加密文件较多时对 `apk.tar.enc`、`media.tar.enc` 等分别解密；口令提示可能要求大小写变换、去空格或替换字符，按线索尝试。
- 关联：[[defense-forensics-ios-encrypted-backup-pin-bruteforce-plist]]（iOS 加密备份与口令恢复的同类思路）、[[ctf-forensics-veracrypt-key-from-mobile-notes-cross-evidence]]（手机侧线索进入桌面容器解密的跨证据链）。
- 边界：口令错误或备份版本不受 `kobackupdec` 支持时无法解密；`dumpfiles` 可能导出不完整，需按文件头修复或换用磁盘镜像；新版手机助手的备份格式可能变化，需匹配工具版本。

## 检测与防御

- 取证侧：手机备份含大量个人数据，解密结果应按敏感证据保管；保留原始备份包与解密输出目录结构，记录工具版本与口令来源。
- 防御侧：手机备份使用强口令并启用系统级加密；备份完成后从 PC 删除明文/可解密备份；PC 端内存转储与调试接口应限制权限并审计。
