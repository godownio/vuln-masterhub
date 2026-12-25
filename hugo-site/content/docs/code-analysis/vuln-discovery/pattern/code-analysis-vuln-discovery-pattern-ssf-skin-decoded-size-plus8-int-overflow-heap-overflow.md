---
id: code-analysis-vuln-discovery-pattern-ssf-skin-decoded-size-plus8-int-overflow-heap-overflow
title: 搜狗输入法 .ssf 皮肤包 decoded_data_size+8 32 位整数溢出：分配过小缓冲区后 zlib 解压写入造成堆溢出
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery/pattern
technique: decoded-size-plus-header-int-overflow-small-alloc-heap-overflow
tags:
- integer-overflow
- heap-overflow
- file-parser
- zlib
- 32bit
- windows
- vulnerability-analysis
- pattern
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1353
  verified_at: '2026-12-17T09:15:03+08:00'
  notes: 已对照原文全文与img/19、26核对：decoded_data_size取自解码结果前4字节、decoded_data_size+8 32位回绕为7、get_mem_by_obj分配过小后写8字节Skin+version头并zlib_decompress解压写入的代码片段与原文一致；原文明确称设为0xffffffff可致分配过小、后续堆溢出且漏洞已提交修复；无PoC/无CVE、未给受影响版本，卡片已如实标注边界并保留medium置信度。
url: /docs/code-analysis/vuln-discovery/pattern/code-analysis-vuln-discovery-pattern-ssf-skin-decoded-size-plus8-int-overflow-heap-overflow/
draft: false
kb_aliases:
- 皮肤包解码长度整数溢出
- decoded_data_size 整数溢出
- decoded_data_size + 8 overflow
- .ssf 皮肤堆溢出
- 解压目的缓冲区分配过小堆溢出
---

## 一句话结论

搜狗输入法皮肤安装程序（`SGTool.exe`）解析新版皮肤包 `.ssf`（`Skin` + version=3）时，先用自有算法把文件偏移 8 起的数据解码成 zlib 流，流的前 4 字节 `decoded_data_size` 被直接用于 `decoded_data_size + 8` 并传给 `get_mem_by_obj(&lpMem, 0, decoded_data_size + 8)` 分配缓冲区，没有做 32 位加法溢出校验；把 `decoded_data_size` 改写成 `0xFFFFFFFF` 时 `+8` 回绕成 7，只分配到极小内存，随后向该缓冲区写入 8 字节 `Skin`+version 头并用 `zlib_decompress` 解压数据，造成堆溢出（作者提交后已修复）。

## 原理

- **解析链**：`.ssf` 由 `decompress_skinv3 0x053B320` 整体读入内存 → `handle_skinv3 0x0053A8C0` 校验 `size >= 8`、头 4 字节为 `Skin`、`version`（该路径只处理 v3）→ 对文件偏移 8 起的数据调用 `decode_data_to_zlib(obj_, buf, &new_size, content_off_8, fsize_sub_8)`（自实现的解码，对应 `0x0639610`），解码结果为 zlib 格式，保存在 `buf`，长度 `new_size`。
- **长度字段取自文件内容**：`size_4 = new_size - 4; decoded_data_size = *buf_;` —— 解码结果的前 4 字节即「解压后数据大小」，完全由皮肤文件内容决定。
- **分配**：`v6 = decoded_data_size + 8; v4 = get_mem_by_obj(&lpMem, 0, decoded_data_size + 8);` 随后 `*v4 = header; *(v4 + 1) = HIDWORD(header);` 把 `Skin`+version 8 字节头写回新缓冲区，再 `zlib_decompress((v4 + 1), &decoded_data_size, buf__ + 4, size_4)` 把 zlib 流（`buf+4`，长度 `size_4`）解压到 `v4+8` 起的缓冲区，解压长度上限即 `decoded_data_size`（实参 `&decoded_data_size`）。
- **溢出点**：`decoded_data_size + 8` 是 32 位无符号加法。`decoded_data_size = 0xFFFFFFFF` 时结果为 `7`，`get_mem_by_obj` 只分配极小内存块；紧接着写 8 字节头、再解压最多 `0xFFFFFFFF` 字节数据到该缓冲，超出分配大小，形成堆溢出。
- **为何成立**：长度字段的信任边界在「解密/解码后的内容」上——虽然数据经过私有解码 + zlib，但解码是可逆的、攻击者可自行构造合法编码的 `.ssf`；代码只在解压前读了长度并信任它做分配，却没有把「分配的容量」与「实际解压写入上限」用同一个溢出安全的表达式约束。
- **边界**：原文只指出该缺陷并称「漏洞已于 3 个月前提交并修复」，没有给出 PoC 构造脚本、崩溃现场或 CVE 编号，也没有展开后续利用（谁被覆盖、能否走到代码执行）。本卡按根因/模式记录，confidence 取 medium。

## 触发条件

- 目标运行带该缺陷版本的搜狗输入法：能解析 `.ssf` 皮肤（Skin v3）的 `SGTool.exe`（原文分析的是 2018-10-9 / 9.1.0.2657 版，实际解析在 `SGTool.exe -daemon` 守护进程中进行；原文未给出受影响版本区间与修复版本）。
- 攻击者能构造并让用户安装一个 `.ssf` 皮肤包：双击 `.ssf` 或执行 `SGTool.exe -line 0 -border --appid=skinreg -install -c "<file>.ssf" -q -ef` 均可触发。
- `.ssf` 头为 `Skin` + version 3；其自定义解码输出的前 4 字节（`decoded_data_size`）可控，例如设为 `0xFFFFFFFF`。

## 利用步骤

1. 按格式逆向结果构造 v3 皮肤包：`Skin`(4B) + version=3(4B) + 自定义解码数据。
2. 让自定义解码输出的前 4 字节（`decoded_data_size`）为 `0xFFFFFFFF`，其后（`buf+4` 起）放 zlib 压缩流；`size_4 = new_size - 4` 即流长度。
3. 把 `.ssf` 交给目标安装（双击或上述命令行）。
4. 解析流程执行到 `decoded_data_size + 8` → 32 位回绕为 7 → `get_mem_by_obj` 分配过小 → 写 `Skin`+version 头 + `zlib_decompress` 解压数据写到缓冲之外 → 堆溢出。
5. 原文未给出后续利用（覆盖对象与利用链），仅确认缺陷点并已由厂商修复。

## PoC

无 PoC（原文未给出构造脚本或崩溃现场）。触发点代码（反编译片段，地址为原文标注）：

```c
// handle_skinv3 (0x0053A8C0) 内，decode_data_to_zlib 之后
size_4 = new_size - 4;
decoded_data_size = *buf_;                 // 从解码后的数据里取开头 4 字节，可信度存疑
v6 = decoded_data_size + 8;                // 32 位加法：0xFFFFFFFF + 8 回绕成 7
v4 = get_mem_by_obj(&lpMem, 0, decoded_data_size + 8);
v16 = header;                              // 原始 "Skin" 头
*(v4 + 1) = HIDWORD(header);               // 写 version（偏移 4）
*v4 = v16;                                 // 写 "Skin"（偏移 0）
if ( zlib_decompress((v4 + 1), &decoded_data_size, buf__ + 4, size_4) )
{ ... }
```

## 变体与关联

- 同文章格式逆向：[[code-analysis-reverse-windows-sogou-ssf-skin-v3-format-parser-locate-reverse]]（`.ssf` Skin v3 结构、解析函数定位）。
- 同模式（长度字段参与分配、算术回绕导致分配过小后写入）可对照：[[binary-pwn-kernel-smbghost-cve-2020-0796-srv2decompressdata-int-overflow-lpe]]（SMBGhost：OriginalCompressedSegmentSize+Offset 回绕成极小分配后解压越界，与本卡几乎同构）、[[code-analysis-cve-2018-18557-libtiff-jbig-decode-size-unchecked-heap-overflow]]（按另一来源的长度分配、按解码结果实际长度拷贝）、[[binary-pwn-heap-custom-allocator-negative-size-alignment-overflow]]（对齐后极小 chunk 被超长写入）、[[binary-pwn-kernel-cve-2016-0165-rgnmemobj-vcreate-integer-overflow-bitmap-lpe]]（计数乘元素大小 32 位溢出致池分配过小）。
- 变体：`decoded_data_size` 设为其它接近 `2^32` 的值（如 `0xFFFFFFF8`~`0xFFFFFFFF`）都可让 `+8` 回绕到很小的值；只要解压流能产出超过分配容量的数据即可溢出。

## 检测与防御

- **修复**：升级到厂商已修复版本（原文称已提交并修复，未给出补丁细节）；代码层面应把分配长度写成溢出安全的 `size_t`/带检查加法（如 `if (decoded_data_size > MAX - 8) 拒绝`），并核对 zlib 解压声明的 `destLen` 不超过实际分配容量。
- **检测**：扫描 `.ssf` 时关注 `Skin` 头 + version 3 且解码后前 4 字节为大值（如 `0xFFFFFFFF` 附近）的文件；对皮肤解析进程（`SGTool.exe`/`SogouExe.exe`）的异常堆访问崩溃做告警。
- **通用审计要点**：看到「读入长度字段 → 加固定头长度 → 分配 → 按同一长度写入/解压」的代码路径，要检查加法是否可能 32 位回绕、以及写入上限与分配大小是否同源校验。
