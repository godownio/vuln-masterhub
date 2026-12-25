---
id: code-analysis-reverse-windows-dropper-tail-config-table-zlib-dll-loadlibrary
title: Windows dropper 尾部配置表：文件末 DWORD 为配置项数，每条 [偏移+大小+文件名+文件名长度]，.dll 条目 zlib 解压后在临时目录 LoadLibraryA 加载
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: dropper-tail-config-table-zlib-loadlibrary
tags:
- windows
- malware-analysis
- dropper
- config
- zlib
- loadlibrary
- reverse-engineering
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T14:19:36+08:00'
  notes: 已对照原文与全部本地截图核对：文件末 DWORD 配置项数为 2、两条配置项（偏移 0xC000/大小 0xD6FA/名字长度 0x10 的 wkcli2000002.dll；偏移 0x196FA/大小 0x4F/名字长度 8 的 dvpi.dna）、.dll 条目 sub_401A95 zlib 解压、临时目录 LoadLibraryA(dll_path) 加载、末尾 DeleteFileA 均与原文及截图一致；解析脚本按 [offset][size][name][nameLen] 自尾向前回读与截图结构一致；affected_versions 原文未标注，不设置。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-dropper-tail-config-table-zlib-dll-loadlibrary/
draft: false
kb_aliases:
- 尾部配置表 dropper
- 文件末尾 DWORD 配置项数
- 配置项 偏移 大小 文件名 文件名长度
- zlib 解压 DLL 载荷
- wkcli2000002.dll
- dvpi.dna
---

## 一句话结论

某 Windows 木马的 dropper 把配置表放在文件尾部：最后 4 字节 DWORD 是配置项个数（样本为 2），每个配置项依次为 [文件偏移 DWORD][文件大小 DWORD][文件名][文件名长度 DWORD]（样本为 wkcli2000002.dll 与 dvpi.dna）；dropper 按表从自身切出数据释放文件，文件名为 .dll 的条目先做 zlib 解压得到真正的 PE，写到临时目录后用 LoadLibraryA 加载。

## 原理

- **配置表位置**：配置文件保存在 dropper 文件尾部。解析时先读文件最后一个 DWORD 作为配置项个数（样本中为 2），说明尾部有 2 个配置项。
- **配置项结构**：每条为 `文件偏移 + 文件大小 + 文件名 + 文件名长度`：
  - 文件偏移：被释放文件在 dropper 文件中的偏移位置；
  - 文件大小：被释放文件在 dropper 中占用的字节数；
  - 文件名：被释放文件保存的文件名；
  - 文件名长度：文件名的字节长度（放在条目最后，因此可从文件尾向前逐条回读）。
- **样本配置表（按截图十六进制）**：2 个条目——`wkcli2000002.dll`（偏移 0xC000，大小 0xD6FA，名字长度 0x10）与 `dvpi.dna`（偏移 0x196FA，大小 0x4F，名字长度 8），最后是配置项数 `02 00 00 00`。dna 文件保存 10 个 CC 地址（十六进制 socket 结构）。
- **释放流程**：定位到每个配置项后，按偏移/大小从 dropper 自身读出内容写入对应文件。
- **.dll 条目特殊处理**：若文件扩展名是 dll，则对配置项内容做 zlib 解压（截图 `sub_401A95(&FileName, &vNewFilePath, 0)`，旁边标注“zlib 解压缩”），解压出的数据才是真正的 PE；dropper 将其释放到临时目录，再用 `LoadLibraryA(dll_path)` 加载（截图为 `push offset dll_path; call LoadLibraryA`）。
- **分析视角**：这类“尾部配置表 + 压缩载荷”让单文件即可携带多个组件，静态扫描只看 PE 本体看不到真实载荷；需按结构把条目切出并解压。

## 触发条件

- Windows PE dropper，文件尾部带有“配置项数 + 多条配置项”的结构化配置表。
- 释放的条目扩展名为 .dll 时走 zlib 解压分支并以 LoadLibraryA 加载；其他扩展名（如 .dna 配置）直接写盘。
- 分析视角：样本运行后会释放并加载被压缩的 DLL。

## 利用步骤

分析步骤（非攻击步骤）：

1. 读取文件最后 4 字节 DWORD 得到配置项个数 N。
2. 从文件尾向前回读 N 条配置项：先读文件名长度（DWORD），再读文件名，再读文件大小（DWORD）、文件偏移（DWORD）。
3. 按偏移/大小从样本中切出各条内容。
4. 扩展名为 .dll 的条目做 zlib 解压，得到真实 PE 后再逆向；.dna 等配置直接查看内容（本样本为 10 个 CC 地址）。
5. 用 LoadLibraryA 加载点（临时目录）作为动态分析断点或沙箱监控点。

## PoC

按原文配置结构整理的解析脚本（仅用于样本分析）：

```python
import struct, zlib

data = open('dropper.bin', 'rb').read()
p = len(data) - 4
count = struct.unpack_from('<I', data, p)[0]          # 文件末 DWORD = 配置项数
entries = []
for _ in range(count):
    p -= 4
    name_len = struct.unpack_from('<I', data, p)[0]   # 文件名长度
    p -= name_len
    name = data[p:p + name_len].decode('latin1')      # 文件名
    p -= 4
    size = struct.unpack_from('<I', data, p)[0]       # 文件大小
    p -= 4
    offset = struct.unpack_from('<I', data, p)[0]     # 文件偏移
    entries.append((offset, size, name))

for offset, size, name in entries:
    blob = data[offset:offset + size]
    if name.lower().endswith('.dll'):
        blob = zlib.decompress(blob)                  # .dll 条目 zlib 解压才是真正 PE
    open(name, 'wb').write(blob)
```

样本配置项示例（按截图）：`wkcli2000002.dll`（offset 0xC000, size 0xD6FA）、`dvpi.dna`（offset 0x196FA, size 0x4F），配置项数 2。

## 变体与关联

- 相关：[[code-analysis-reverse-windows-dropper-self-append-trailer-length-selfcopy-system]]（尾部倒数 8/4 字节长度字段切出单个内嵌 exe 的 dropper，结构更简单、无配置表与 zlib）。
- 同族思路：配置表放 overlay/资源段/尾部，条目记录 offset+size+name；压缩算法可换 aPLib/LZNT1/AES 等。
- 后续链：释放的 `wkcli2000002.dll` 负责 C2 初始化通信（见 [[code-analysis-reverse-windows-c2-init-random-key-hash-ack-mutex-name]]），其字符串解密见 [[code-analysis-reverse-windows-custom-key-rotation-xor-string-decrypt]]。
- 边界：配置表被加密/校验时需先逆向解密；.dll 条目不压缩时直接写盘。

## 检测与防御

- 检测：静态检查 PE 末尾 DWORD 指向的结构化配置表（多条 offset/size/name/nameLen）；样本写临时目录 DLL 后 LoadLibraryA 的行为链；dna 类小配置文件的写盘。
- 防御：EDR 监控临时目录 DLL 落盘 + LoadLibrary 行为；限制临时目录可执行加载；对单文件 dropper 做尾部结构解析与内存扫描。
