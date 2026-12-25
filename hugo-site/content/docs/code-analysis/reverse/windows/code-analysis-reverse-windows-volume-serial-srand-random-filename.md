---
id: code-analysis-reverse-windows-volume-serial-srand-random-filename
title: 硬盘卷序列号做 srand 种子生成随机文件名：GetVolumeInformationA 取卷序列号 + srand/rand()%26 拼 6 字符名 + 点 + 3 字符扩展名，用于保存 CC 配置并篡改文件时间
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: volume-serial-srand-random-filename
tags:
- windows
- malware-analysis
- random-filename
- srand
- volume-serial
- anti-forensics
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T14:19:44+08:00'
  notes: 已对照原文文字与截图核对：GetVolumeInformationA 取卷序列号、srand(vSerialNum+a2)、rand()%26 拼 6 位加点和 3 位字母文件名、用于保存加密后 CC 地址并篡改文件时间，均与原文及截图一致；已按截图补全 GetVolumeInformationA 的 8 个参数，并把 FileTime 相关 API 的出处修正为同文 Svc.dll 一节 API 表（原文未标注所属模块）；affected_versions 原文未标注，不设置。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-volume-serial-srand-random-filename/
draft: false
kb_aliases:
- 卷序列号 随机文件名
- GetVolumeInformationA srand
- 硬盘序列号 种子 rand
- 随机 6 字符文件名
- 随机文件名 隐藏 CC 配置
- SerialNum srand
---

## 一句话结论

某木马用 `GetVolumeInformationA` 取到的硬盘卷序列号做 `srand` 种子，再 `rand() % 26` 拼出 6 个小写字母的文件名、加 `.` 后再拼 3 个小写字母扩展名（形如 `xxxxxx.yyy`），用这个随机文件名保存加密后的 CC 地址配置，并篡改该文件的时间信息以隐藏行为。

## 原理

- **种子来源**：`GetVolumeInformationA(&v9, 0, 0, (LPDWORD)&vSerialNum, 0, 0, &v11, 0x104u)` 取当前盘卷序列号 `vSerialNum`；`srand(vSerialNum + a2)` 以卷序列号为种子（`a2` 为附加偏移/参数）。
- **生成规则**（截图伪代码）：
  - 前 6 位：`do { *(_BYTE *)(++v2 + a1 - 1) = v8[rand() % 26]; } while (v2 < 6);`
  - 第 7 位写 `'.'`：`*(_BYTE *)(a1 + 6) = '.';`
  - 后 3 位：`do { v4 = rand(); v6 = v4; *(_BYTE *)(a1 + ++v3 + 6) = v8[(unsigned int)(v6 % 26)]; } while (v3 < 3);`
  - 结果形如 `abcdef.ghi`（6 字母 + 点 + 3 字母）。
- **用途**：该随机文件名用于保存加密后的 CC 地址（原文：随机文件名用于保存加密后的 CC 地址）；同时“为了隐藏行为，程序还将篡改此文件的时间信息”（原文一句话，未展开具体 API；同文 Svc.dll 一节的动态 API 表中可见 FileTimeToLocalFileTime/GetFileTime 等时间相关 API，原文未标注其所属模块）。
- **为什么用卷序列号做种子**：同一机器上每次运行生成的随机名一致（可用作本机配置定位），又不依赖时间，难以按文件名特征做静态规则。
- **分析视角**：样本调用 GetVolumeInformationA 后紧跟 srand/rand 拼文件名，是定位配置文件名与 CC 配置的入口。

## 触发条件

- Windows 样本调用 GetVolumeInformationA 取卷序列号作为 srand 种子，用 rand()%26 生成字母随机文件名。
- 分析视角：样本运行后会按此规则在当前目录/临时目录生成 `xxxxxx.yyy` 文件。

## 利用步骤

分析步骤（非攻击步骤）：

1. 在样本中定位 GetVolumeInformationA 调用，取其后传入 srand 的卷序列号。
2. 记录 rand()%26 的取字符表与 6+3 的拼装顺序。
3. 在本机用同样种子复现文件名，定位生成的配置文件。
4. 读取该配置文件（本样本为加密后的 CC 地址）并继续解密分析。

## PoC

按截图伪代码整理的生成逻辑：

```c
DWORD vSerialNum = 0;
char name[16];
GetVolumeInformationA(&v9, 0, 0, &vSerialNum, 0, 0, &v11, 0x104u);   // 取卷序列号
srand(vSerialNum + a2);

int i = 0;
do { name[i++] = 'a' + rand() % 26; } while (i < 6);             // 6 位字母
name[6] = '.';
i = 0;
do { name[7 + i] = 'a' + rand() % 26; } while (++i < 3);         // 3 位扩展名
name[10] = '\0';                                                  // 形如 abcdef.ghi
```

说明：原文只给出伪代码截图，未给出字符表 `v8` 的完整内容（按 `rand()%26` 推断为 26 个小写字母）；`a2` 的含义原文未说明。

## 变体与关联

- 同类随机文件名：[[code-analysis-reverse-windows-ryuk-dropper-srand-tickcount-public-shell-execute]]（srand(GetTickCount) 生成 5 字母名）、[[code-analysis-reverse-windows-bat-recon-encrypted-multipart-c2-downloader]]（GetTickCount 种子生成 `a_%04x.bat`）。
- 卷序列号的其他用法：作为受害者 ID/指纹回传（如 [[code-analysis-reverse-windows-kimsuky-eset-update-string-decrypt-c2]]、[[code-analysis-reverse-windows-seduploader-apt28-office-test-loader-c2-sample-analysis]]）。
- 关联本样本链：[[code-analysis-reverse-windows-c2-init-random-key-hash-ack-mutex-name]]（随机文件名保存的 CC 配置用于初始化通信）。
- 变体：种子可换 GetTickCount/CPU 信息/系统时间；字符集与长度可变。

## 检测与防御

- 检测：进程先调 GetVolumeInformationA 再调 srand/rand 并写随机名文件；文件系统出现 `^[a-z]{6}\.[a-z]{3}$` 形态的新文件；文件时间被改写（创建/修改时间与写入时间不一致）。
- 防御：EDR 监控卷序列号读取 + 随机文件名写盘组合行为；对新建配置文件做内容与时间戳基线检查。
