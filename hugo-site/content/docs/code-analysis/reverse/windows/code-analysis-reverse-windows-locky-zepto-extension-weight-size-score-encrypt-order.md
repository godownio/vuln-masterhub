---
id: code-analysis-reverse-windows-locky-zepto-extension-weight-size-score-encrypt-order
title: Zepto/Locky 勒索文件评分排序：扩展名权值表（wallet.dat 7 最高、密钥证书 6、文档 4-5、媒体 -15）+ 文件大小四档扣分，高分文件先加密
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: locky-zepto-extension-weight-size-score-encrypt-order
tags:
- windows
- ransomware
- locky
- zepto
- file-encryption
- encryption-order
- scoring
- malware-analysis
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T13:51:09+08:00'
  notes: 已对照原文文字核对：扩展名权值表（wallet.dat 7 最高、密钥证书 6、文档 4-5、媒体 -15）、文件大小四档扣分（0x100000/0xA00000/0x6400000/0x3E800000 对应减 5/15/25/35）、高分先加密、随机 GUID 名加 .zepto 后缀、删卷影副本、系统目录不加密、网络共享加密均与原文一致；原文权值表为纯文本平铺且 .sxc 至 .sxi 一行 20 个扩展名对 19 个数值，对应关系已在正文注明无法一一确认；外链图未下载，卡未依赖图内独有细节；真实 IOC 未入卡；affected_versions 原文未标注，不设置。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-locky-zepto-extension-weight-size-score-encrypt-order/
draft: false
kb_aliases:
- Zepto 勒索
- Locky 文件权值
- 扩展名权值 加密顺序
- 文件评分 先加密
- wallet.dat 权值 7
- 勒索加密优先级
- zepto 后缀
---

## 一句话结论

Zepto（Locky 家族）在加密前对每个待加密文件按“扩展名基础权值 + 文件大小扣分”计算综合分数：`wallet.dat` 权值最高为 7，密钥/证书类（`.key/.crt/.csr/.p12/.pem`）为 6，Office/文档类 4-5，代码类 3-4，图片 -3~-4，压缩包/备份 -10，音视频 -15；再按文件大小四档扣分（>0x100000 减 5、>0xA00000 减 15、>0x6400000 减 25、>0x3E800000 减 35），分数高的文件先加密、分数低的后加密——优先锁住小体积高价值文件（钱包、密钥、文档），把大体积媒体文件排到最后。

## 原理

- **扩展名权值表**：样本为每个目标扩展名预置一个基础分（原文以文本列给出，见 PoC 表），其中 `wallet.dat`（比特币钱包文件）权值最高 7，其余从 6 到 -15。权值为正的几乎都是文档/表格/演示/源码/数据库/设计文件与密钥证书；图片为负，压缩包/备份为 -10，音视频为 -15。
- **文件大小扣分**：在基础分上再按文件大小扣分——大于 `0x100000`（1 MiB）减 5；大于 `0xA00000`（10 MiB）减 15；大于 `0x6400000`（100 MiB）减 25；大于 `0x3E800000`（1000 MiB）减 35。文件越大分数越低。
- **为什么这样排序**：原文明确“在计算出文件分数后，分数越高越先被加密，分数低的，后被加密”。勒索要在有限时间窗口内最大化收益——先加密体积小、价值高的钱包/密钥/文档，大文件（视频等）即使来不及加密也不影响核心勒索筹码；若加密中途被中断，已加密的高价值部分仍足以施压。`wallet.dat` 排第一也说明目标明确包含加密货币钱包。
- **加密后的命名与收尾**：加密后把文件随机改名为 GUID 样式文件名 + `.zepto` 后缀（原文示例 `UUB6IMA8-TAQI-48FJ-BB4C-97E142067AC0.zepto`）；删除所有卷影副本；系统文件夹与系统文件不加密（保证系统能运行以支付赎金）；对网络共享目录同样搜索并加密。
- **加密算法（原文仅以截图展示）**：导入内置 RSA 公钥，生成随机 AES 密钥对文档加密；原文截图未本地化，RSA 位数、每文件/每受害机密钥关系与 AES 模式等细节无法从文字确认。

## 触发条件

- 样本（Zepto/Locky 家族，经 HTA 下载器投递，见关联卡）在 Windows 上以当前用户权限运行，对目标目录有读写权限。
- 文件扩展名在权值表内（不在表中的扩展名如何处理，原文未说明）；文件大小跨过 0x100000 / 0xA00000 / 0x6400000 / 0x3E800000 阈值时触发扣分。
- 加密范围含本地磁盘与可访问的网络共享；系统文件夹/系统文件被跳过。

## 利用步骤

1. 在样本中定位扩展名→权值表（字符串或数据结构）与四档大小判断（`0x100000`/`0xA00000`/`0x6400000`/`0x3E800000`）及对应扣分（5/15/25/35）。
2. 复现评分函数：`分数 = 扩展名权值 - 大小扣分`（多档阈值是否叠加，原文表述为“如果大于…分数=基础分-5/-15/-25/-35”，按档取值即可）。
3. 对目录内文件计算分数并按降序排序，验证“高分先加密、低分后加密”的顺序。
4. 观察高分目标：`wallet.dat`(7)、`.key/.crt/.csr/.p12/.pem`(6)、Office/文档(4-5) 优先；媒体文件(-15)最后。
5. 结合改名规则（随机 GUID 名 + `.zepto`）与卷影副本删除行为确认样本家族。

## PoC

评分伪代码（按原文公式）：

```text
weight = WEIGHT_TABLE.get(ext, DEFAULT)     # 未在表中的扩展名处理方式原文未说明
score  = weight
if size > 0x100000:   score -= 5
if size > 0xA00000:   score -= 15
if size > 0x6400000:  score -= 25
if size > 0x3E800000: score -= 35

order = sorted(files, key=score, reverse=True)   # 分数越高越先加密
```

原文扩展名权值表（按原文文本列整理；`wallet.dat=7` 来自原文文字说明；`.ltx` 的 `-01`、`.n64` 的 `4` 按原文照录，疑为原文笔误/排版问题；`.sxc`…`.sxi` 一行原文列出 20 个扩展名却只有 19 个数值，该行各扩展名与数值的对应无法从原文一一确认）：

```text
wallet.dat                                                  7
.key .crt .csr .p12 .pem                                    6
.doc .odt .ott .sxw .stw                                    5
.ppt .xls                                                   5
.pdf .csv .txt .xml                                         2
.rtf .uot .3ds .max                                         4
.3dm .dot .docx .docm .dotx .dotm .602 .hwp                 4
.ods .ots                                                   5
.sxc .slk .xlsh .xlsm .xlsx .xltm .xltx .wk1 .odp .otp .sxi 5
.stc .dif .xlc .xlm .xlt .xlw .wks .123 .wb2                4
.sti .pps .pot .sxd .std .uop                               4
.pptm .ppts .potm .potx                                     5
.odg .sxm .mml                                              5
.otg .docb .ppam .ppsx .ppsm .sldx .sldm                    4
.ms11 .lay .lay6 .asc                                       4
.onetoc2 .pst                                               5
.001 .002 .003 .004 .005 .006 .007 .008 .009 .010 .011      2
.SQLITE3 .SQLITEDB .sql                                     3
.mdb .db .dbf .odb .frm .MYD .myi .ibd .mdf .ldf            3
.php .c .cpp .pas .asm .h                                   4
.js .vb .vbs .pl                                            3
.dip .dch .sch .brd                                         3
.cs .asp .rb                                                4
.java .jar .class                                           3
.sh .bat .cmd                                               3
.psd                                                        1
.nef .tiff .tif .jpg .jpeg                                  -2/-3/-3/-3/-3
.cgm .raw                                                    -3
.gif .png .bmp .svg .djvu                                    -4
.zip .rar .7z                                                -10
.gz .tgz .tar .bak .tbk .tar.bz2 .paq .arc .aes .gpg         -10
.apk .asset .assef .bik .bsa .d3dbsp .das .forge .iwe .lbf  -10
.litemo .litesq .ltx .re4 .sav .upk .wallet                  -10（.ltx 原文 -01）
.vmdk .vdi .qco2                                             -12
.mp3 .wav .swf .wmv .mpg .vob .mpeg .avi .mov .mp4           -15
.3gp .mkv .3g2 .flv .wma .mid .m3u .m4u .m4a                -15
.n64                                                        4
```

说明：原文以纯文本逐列给出扩展名与数值，上表按顺序对应整理；原文未说明权值为 0 或未列出扩展名的处理，也未说明多档大小阈值是否叠加。原文截图未本地化，未执行样本。

## 变体与关联

- 同篇投递链：[[code-analysis-reverse-windows-locky-zepto-hta-dual-download-decrypt-merge-dll-rundll32-export]]（HTA 双文件下载 → 解密合并 DLL → rundll32 导出加载）。
- 同类加密范围/优先级卡：[[code-analysis-reverse-windows-ransomware-large-file-intermittent-encryption-three-128kb]]（大文件只加密首/中/尾 128KB）、[[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]]（白名单目录）、[[code-analysis-reverse-windows-ransomware-wnetopenenum-share-encrypt-drivetype-loop]]（网络共享枚举加密）、[[defense-forensics-ransomware-entry-host-encrypted-last]]（入口主机最后加密）。本卡是 Locky/Zepto 特有的显式“扩展名权值 + 大小扣分”排序。
- 同类反恢复（删卷影）与语言门控（俄语系统不感染）、超长 sleep 反沙箱行为见库内对应卡，本文不再单独建卡。
- 变体：权值表随变种变化；部分 Locky 变种用 `.zepto`/`.odin`/`.thor` 等后缀，命名均为随机 GUID 样式。

## 检测与防御

- 检测：样本内含 `wallet.dat` 与上述扩展名权值表字符串、`0x100000/0xA00000/0x6400000/0x3E800000` 常量；文件被改名为随机 GUID + `.zepto`；加密顺序呈现“小体积高价值文件先于大媒体文件”；同时出现删卷影副本命令。
- 防御：离线/不可变备份；对 `wallet.dat`、密钥证书、文档等高价值小文件做重点保护与异地备份（它们在评分中排最前、最早被加密）；监控批量改名与 `.zepto` 后缀；限制普通用户对网络共享的写权限；限制 `vssadmin` 等卷影操作。
