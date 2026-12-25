---
id: code-analysis-reverse-windows-ryuk-hermes-same-source-callflow-marker-batch-attribution
title: 勒索样本同源判定（Ryuk 与 HERMES）：加密函数调用流图近乎一致、文件尾 marker 的生成/检查代码相同（HERMES 字面量，>0x4C4B40 字节追加 |uid|HERMES），window.bat/删卷影脚本与 PUBLIC、UNIQUE_ID_DO_NOT_REMOVE 释放物一致
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: ryuk-hermes-same-source-callflow-marker-artifact-attribution
tags:
- windows
- ransomware
- malware-analysis
- reverse-engineering
- attribution
- marker
- call-graph
- hermes
- ryuk
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:44:27+08:00'
  notes: 已对照原文全文与图 03/04/05 核对：加密函数调用流图对比（图3）、marker 生成（图4：HERMES 字面量、文件 > 0x4C4B40 时追加 |uid|HERMES、ml_num_to_uid_ex/ml_num_to_uid 十进制 uid、ml_strcat_a 拼接、else ml_wmemmove 只写 HERMES）、marker 检查（图5：逐字节 H/E/R/M/E/S 比较、CloseHandle、return 5、循环 v12<0x14）、window.bat/PUBLIC/UNIQUE_ID_DO_NOT_REMOVE 释放一致、32/64 位同逻辑与原文一致；HERMES 2017-10 出处、Lazarus/SWIFT 背景为原文表述。匿名化：原文作者/机构名、勒索信真实邮箱与钱包地址均未入卡。未验证点：未复跑样本；'运营者相同' 为原文推断，卡内已注明边界。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-ryuk-hermes-same-source-callflow-marker-batch-attribution/
draft: false
kb_aliases:
- Ryuk HERMES 同源
- HERMES marker 生成与检查
- 加密函数调用流图比对
- window.bat 批处理指纹
- UNIQUE_ID_DO_NOT_REMOVE 释放物
- PUBLIC 公钥文件
- 勒索家族归属分析
- 样本同源判定
---

## 一句话结论

判定 Ryuk 与 HERMES 勒索软件同源的四类代码/行为指纹：① 加密主函数的控制流图（调用流图）结构高度一致；② 文件尾防重复加密 marker 的**生成与检查代码**相同——都构造字面量 `HERMES`，文件大于 `0x4C4B40`（5,000,000）字节时追加 `|uid|HERMES`（uid 用 `ml_num_to_uid_ex` 十进制生成），否则只写 `HERMES`，检查时逐字节比对文件尾是否已含 `HERMES`（命中即跳过，返回 5）；③ 同一白名单路径下写入 `window.bat`，删卷影/备份的脚本相同；④ 都释放 `PUBLIC`（RSA 公钥）与 `UNIQUE_ID_DO_NOT_REMOVE`（硬编码 key）两个文件；且 32/64 位版本逻辑一致，说明底层代码相同。

## 原理

- **调用流图（CFG）比对**：把两份样本的加密主函数用 IDA 生成调用流图叠放对比（截图 Hermes vs Ryuk 32-bit），节点结构与分支走向几乎一一对应——说明加密主循环出自同一套源码。
- **marker 字面量相同**：HERMES 中 marker 由 `*(_DWORD *)s_HERMES = 'MREH'; *(_WORD *)&s_HERMES[4] = 'SE'; s_HERMES[6] = 0;` 拼出 `HERMES`；Ryuk 32-bit 用 `strcpy(s_HERMES, "HERMES")`。两者都以 `HERMES` 作为"已加密"标记（Ryuk 甚至没有改掉这个 marker）。
- **marker 生成逻辑一致**：`if (文件大小 > 0x4C4B40h)`：`SetFilePointerEx(hFile, 0, 0, FILE_END(2))` 定位文件尾；`ml_num_to_uid_ex(num, &uid, 10)` 生成十进制 uid；`ml_strcat_a(&marker, "|")`、`ml_strcat_a(&marker, &uid)`、`ml_strcat_a(&marker, "|")`、`ml_strcat_a(&marker, s_HERMES)` 得 `|uid|HERMES`；`else` 分支 `ml_wmemmove(&marker, s_HERMES)` 只写 `HERMES`。大文件加 uid 的差异只是同一代码的不同版本。
- **marker 检查逻辑一致**：读取文件尾部（截图 offset 循环 `v12 < 0x14`、逐字节比较 `'H','E','R','M','E','S'`），命中则 `CloseHandle` 并 `return 5`——表示该文件已被加密过，跳过不重复加密。
- **释放物与脚本指纹一致**：两者在相同的白名单目录写入 `window.bat`（含删卷影/备份命令，见 [[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]），并都释放 `PUBLIC`（RSA 公钥）与 `UNIQUE_ID_DO_NOT_REMOVE`（硬编码 key）文件到 Windows 目录子文件夹。
- **32/64 位同逻辑**：Ryuk 的 32 位与 64 位版本共享上述全部逻辑，是"同一底层代码、不同编译目标"的又一标志。
- **背景**：原文提到 HERMES 首次出现于 2017 年 10 月，目标包括台湾远东国际银行；Lazarus 组织经 SWIFT 攻击窃取 6000 万美元（原文表述）。研究者据此认为 Ryuk 运营者与 HERMES 相同，或 Ryuk 开发者获取了 HERMES 源码。

## 触发条件

- 同时持有两个疑似同源样本（或同一家族不同版本）的二进制，并能在反汇编器里对比。
- 两样本存在可对齐的指纹：加密主函数 CFG、marker 字面量/逻辑、释放物文件名、批处理脚本、字符串/常量（如 `0x4C4B40`、`UNIQUE_ID_DO_NOT_REMOVE`）。
- 分析前提：IDA 反编译视图可读。

## 利用步骤

1. 反编译两份样本的加密主函数，生成调用流图（IDA graph view）叠放对比：节点数量/分支结构近似一致 → 同一源代码的有力证据。
2. 搜索 marker 相关代码：定位字面量 `HERMES` 的构造/引用，核对生成分支（文件大小阈值 `0x4C4B40`、`ml_num_to_uid_ex` 十进制 uid、`|uid|HERMES` 拼接、小文件只写 `HERMES`）与检查分支（逐字节比对 `HERMES`、命中 `return 5` 跳过）。
3. 对比落盘产物名：`PUBLIC`、`UNIQUE_ID_DO_NOT_REMOVE`、`window.bat` 是否同名同路径。
4. 对比批处理字符串（vssadmin/del 列表）是否逐字一致。
5. 若存在 32/64 位多版本，验证逻辑一致性；综合得出同源/改名的结论。
6. 记录能用于 YARA/威胁狩猎的家族指纹：`UNIQUE_ID_DO_NOT_REMOVE`、`RSA1`、`HERMES` marker 等。

## PoC

原文截图的 marker 生成对比（HERMES vs Ryuk 32-bit，整理）：

```c
// HERMES
*(_DWORD *)s_HERMES = 'MREH';          // "HERM"
*(_WORD *)&s_HERMES[4] = 'SE';         // "ES"
s_HERMES[6] = 0;
if (file_size > 0x4C4B40) {
    SetFilePointerEx(v4, 0, 0, 2);     // FILE_END
    ml_num_to_uid_ex(num, &uid, 10);   // 十进制 uid
    ml_strcat_a(&marker, "|");
    ml_strcat_a(&marker, &uid);
    ml_strcat_a(&marker, "|");
    ml_strcat_a(&marker, s_HERMES);    // "|<uid>|HERMES"
} else {
    ml_wmemmove(&marker, s_HERMES);    // "HERMES"
}

// Ryuk 32-bit
strcpy(s_HERMES, "HERMES");
if (*v25 > 0x4C4B40) {
    SetFilePointerEx_0(hFile, 0, 0, 2);
    ... 同样的 ml_strcat_a("|") / uid / "|" / s_HERMES ...
} else {
    ml_wmemmove(&marker, s_HERMES);
}
```

marker 检查（两者一致）：文件尾逐字节比对 `H E R M E S`，命中即 `CloseHandle` 并 `return 5`（跳过已加密文件）。

## 变体与关联

- 同文其他场景：[[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]]、[[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]、[[code-analysis-reverse-windows-ryuk-self-image-remote-thread-injection-fixed-base]]、[[code-analysis-reverse-windows-ryuk-dropper-srand-tickcount-public-shell-execute]]。
- 相关：[[code-analysis-reverse-windows-gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl]] 等勒索分析卡采用同样的"行为/字符串指纹"取证思路。
- 边界：marker 字面量相同说明代码复用，但"运营者相同"属原文推断，不能仅凭代码复用判定同一组织；改名后仍沿用 HERMES marker 恰恰是代码复用而非独立实现的证据。

## 检测与防御

- **威胁狩猎**：以 `UNIQUE_ID_DO_NOT_REMOVE`、`RSA1`、`HERMES` marker（`|uid|HERMES` 文件尾结构）、`window.bat` 等作为 YARA/EDR 指纹；查杀时同时扫描文件尾 marker 判断"是否已加密"。
- **取证**：发现勒索事件时提取加密文件尾 marker 与释放物名，可快速关联到家族（HERMES/Ryuk）。
- **防御**：指纹只用于识别与归因，不能替代备份与权限控制；对已知家族的 YARA 规则定期更新。
