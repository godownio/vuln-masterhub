---
id: code-analysis-reverse-windows-vmsk-loader-rolling-xor-inmemory-pe-thread-entry
title: vmsk.exe 加载器：文档图标与伪造版本信息、内嵌块滚动 XOR 0x33 解密代码、解密 PE 后内存加载并在入口点起线程执行
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: vmsk-loader-rolling-xor-0x33-inmemory-pe-thread-entry
tags:
- windows
- malware-analysis
- loader
- xor
- in-memory-loading
- pe
- upx
- version-info-spoof
- ransomware
- anti-analysis
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1534
  verified_at: '2026-12-22T14:33:38+08:00'
  notes: 已对照原文全文与截图核对：0x33 滚动 XOR、temp 更新表达式、vmsk.00405B80 与 00405B49 三参调用、MZ@01B10020/PE@01B10120、起线程 retn 4、CSRSS.EXE 版本伪造与 UPX 1901536→843744 均一致；dedup 排除自身后无 duplicate。未复现样本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-vmsk-loader-rolling-xor-inmemory-pe-thread-entry/
draft: false
kb_aliases:
- vmsk.exe
- 滚动 XOR 0x33 加载器
- 内存加载 PE 加载器
- 伪造 CSRSS.EXE 版本信息
- UPX 勒索主体
- 文档图标伪装加载器
---

## 一句话结论

vmsk.exe 是漏洞利用 shellcode 释放到临时目录的加载器：用文档图标和伪造的版本信息伪装成文档，内部塞入大量垃圾字符串与无意义调用；运行时从自身文件读取加密块，以 0x33 为初始密钥做逐字节滚动 XOR（每个字节与临时变量 temp 异或得到明文并保存，随后更新 temp）解出代码，这段代码再解密内嵌 PE 并在内存中加载，随后开启线程从 PE 入口点执行、主线程 Sleep；被加载的 PE 伪造系统进程 CSRSS.EXE 的版本信息且经 UPX 压缩（`upx -d` 可脱壳），其本体为勒索软件。

## 原理

- **伪装与噪音**：文件使用文档图标仿冒文档；版本信息全部伪造（公司、文件描述、内部名称、版权、源文件名、产品名、产品版本 3.2.6.915 等字段，与真实产品无关）。内部塞入大量无意义字符串和函数调用（IDA 中可见 FindFileData 等结构被填充长英文短语）以增加静态分析与人工阅读成本。
- **内嵌加密块自解密**：从自身文件内读取待解密的加密块（反汇编中对 `vmsk.00405B80` 的调用带三个参数，截图标注为「大小 1696 / 原地址 / 目的地址」），随后以 0x33 为密钥解密代码（调用 `vmsk.00405B49`，三个参数）。原文描述的解密算法为：取出每个加密字符，与临时变量 temp 异或，将结果保存，同时更新 temp 的内容（即滚动密钥，每个字节的密钥随已解出的数据变化）。原文给出的 temp 更新反编译表达式形如 `if (i <= key) temp += key * ((_DWORD)dw_00 + v1 + i) - index * (key >> (temp + v1 - dw_0)); else temp = 5 * v1 - dw_0 - key;`，运算被混淆，静态还原需按样本复算。
- **解密 PE 并内存加载**：解密出的代码主要功能是解密 PE 文件并内存加载执行；内存 dump 中可见 MZ 头（01B10020）与 PE 头（01B10120）。随后程序从结构体取出函数指针、压入 4 个参数后 `call`（`retn 4`），即开启线程到解密出的 PE 入口点执行，主线程通过 Sleep 睡眠。
- **被加载 PE 的伪装与压缩**：该 PE 版本信息伪造成系统进程 CSRSS.EXE（文件描述 Client Server Runtime Process、文件版本 6.3.9600.16384、内部名/源文件名 CSRSS.Exe），并经过 UPX 压缩：`upx -d` 输出 1901536 → 843744 字节（44.37%，win32/pe）。脱壳后为真正的勒索软件主体。
- **为什么这样设计**：加载器把 PE 以加密形式内嵌并只在内存中展开，磁盘上不出现勒索主体文件，静态特征扫描只能看到伪装的加载器；滚动 XOR 与垃圾代码进一步削弱字符串/签名检测。

## 触发条件

- 前置：CVE-2015-1641 钓鱼文档利用成功，shellcode 已在临时目录释放并运行 vmsk.exe。
- 运行环境：32 位 Windows；样本可读写自身文件与内存，可创建线程。
- 分析侧：取得 vmsk.exe 样本；静态定位加密块与解密循环，或在调试器中跟到内存加载 PE 处 dump。

## 利用步骤

1. 从临时目录取得 vmsk.exe，查看图标与版本信息（均为伪造）。
2. 在 IDA 中定位自解密：对 `vmsk.00405B80` 的调用（大小 1696 / 原地址 / 目的地址）与解密调用 `vmsk.00405B49`，读出加密块、0x33 初始密钥与 temp 滚动更新逻辑。
3. 在解密后代码、内存加载与线程入口处下断，确认 PE 解密与内存加载流程；在内存中定位 MZ/PE 头（01B10020 / 01B10120）dump 出 PE。
4. 对 dump 的 PE 执行 `upx -d` 脱壳（1901536 → 843744 字节），确认其伪造的 CSRSS.EXE 版本信息。
5. 转入勒索主体分析（加密方案见关联卡）。

## PoC

无 PoC（样本分析类）。关键要素：

```text
自解密: key = 0x33；逐字节 p[i] = c[i] ^ temp，随后更新 temp（原文仅给出反编译表达式，未给出可直接复现的完整公式）
解密后代码: 解密 PE -> 内存加载 -> 起线程从 PE 入口点执行，主线程 Sleep
内存 dump: MZ @ 01B10020, PE @ 01B10120
被加载 PE: 伪造 CSRSS.EXE 版本信息（6.3.9600.16384），UPX 压缩；upx -d 1901536 -> 843744
```

说明：原文未给出样本哈希与完整解密脚本，以上为按原文文字与截图还原的要素，未在本机复现。

## 变体与关联

- 前置投递链：[[code-analysis-reverse-windows-cve-2015-1641-doc-phishing-ole-activex-shellcode-drop-loader]]；后续勒索主体：[[code-analysis-reverse-windows-bettercallsaul-ransomware-aes-rsa-filename-registry-config]]。
- 同类加载器对照：[[code-analysis-reverse-windows-cryptoshield-resource-rc4-inmemory-pe-loader]]（资源段 RC4 加密 PE 内存加载）、[[code-analysis-reverse-windows-shellcode-rolling-xor-embedded-cs-pe]]（shellcode 滚动 XOR 0x59 解内嵌 PE）、[[code-analysis-reverse-windows-cs-separated-shellcode-stage2-rolling-xor-embedded-pe-map]]（滚动 XOR + 手工映射）。
- 边界：原文未给出 temp 更新函数的完整可复现代码（反编译表达式含混淆运算），也未说明 PE 内存加载的具体映射方式（区段/导入/重定位处理）；未复现。

## 检测与防御

- 检测：文档图标但实为 PE 的文件；版本信息字段异常（伪造公司/产品名）；大量无意义字符串与无意义函数调用；自读自身文件并做 0x33 滚动 XOR 解密；进程内存出现无落盘的 PE 映像（MZ/PE 头）；以线程方式从内存 PE 入口执行；UPX 压缩且版本信息仿冒 CSRSS.EXE 的可执行文件。
- 防御：EDR 监控 Office 子进程在 %TEMP% 释放并运行可执行文件；内存扫描未落盘 PE 与伪造版本信息；安装 CVE-2015-1641 补丁阻断前置投递；重要数据离线备份防勒索。
