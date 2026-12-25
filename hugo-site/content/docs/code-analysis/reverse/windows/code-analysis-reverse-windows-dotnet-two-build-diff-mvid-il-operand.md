---
id: code-analysis-reverse-windows-dotnet-two-build-diff-mvid-il-operand
title: .NET 同源两次构建的 DLL 字节差异归因：0x438 起的 16 字节是 MVID 原始 GUID，0x252 是 Tiny 方法体里 ldc.i4.s 的操作数
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: dotnet-two-build-byte-diff-mvid-il-operand-attribution
tags:
- dotnet
- pe
- metadata
- mvid
- guid
- il
- tiny-header
- dnfile
- byte-diff
- reverse
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:10:46+08:00'
  notes: 已对照原文核对；17 处差异、0x438 MVID、0x2050→0x250 换算与 Tiny 头/IL 解码与原文一致。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-dotnet-two-build-diff-mvid-il-operand/
draft: false
kb_aliases:
- .NET 两版 DLL 差异
- MVID GUID 原始字节 定位
- 第 0x438 字节 差异
- Tiny 方法头 ldc.i4.s
- dnfile MethodDef Revision
- 构建差异 元数据 归因
- 单字节差异 方法体操作数
---

## 一句话结论

同一份 C# 源码两次编译出的托管 DLL 只差 17 个字节时，要用元数据给差异归因：`Module` 表的 `Mvid` 指向 GUID 堆，其 16 个原始字节在文件中唯一命中（示例 `0x438` 起 16 字节）是两次构建的模块版本 ID；而 `MethodDef.Revision` 的 RVA 按「文件偏移 = RVA − 节.VirtualAddress + 节.PointerToRawData」换算（示例 `0x2050`→`0x250`），`0e` Tiny 头（低两位 `10`、CodeSize=`0x0e>>2`=3）后是 `1f`（`ldc.i4.s`）+ 操作数 + `2a`（`ret`）。示例只有 `0x252` 的操作数不同（`0x11`=17 / `0x17`=23），这才是行为差异的来源。

## 原理

- **构建差异的两类来源**：编译产物会有构建期元数据（如 MVID）随时间/构建变化，也会因源码/宏变化而改变方法体 IL；不做归因只看总差异数，就无法判断哪几个字节影响行为。
- **MVID 定位**：`Module` 表的 `Mvid` 列是 `#GUID` 堆里的索引；取出 GUID 堆中该 16 字节的原始值，在文件里搜索应唯一命中（示例两份都只在 `0x438` 命中）。要用**原始字节**搜索/比较——格式化 GUID 文本的前几个字段字节序与文件不同。
- **设备/编译器条件**：示例用 .NET Framework 自带 `csc.exe` 14.8.10001.0（`/target:library /optimize+`，第二份加 `/define:SECOND`），两次输出同名 `Probe.dll` 到不同目录（程序集名不变）；两份都 3072 字节，逐字节比较共 17 处差异：`0x438` 起连续 16 字节（MVID）+ `0x252` 一个字节（IL 操作数）。
- **RVA 到文件偏移**：`MethodDef` 行给出 `Revision` 的 RVA `0x2050`；`.text.VirtualAddress=0x2000`、`.text.PointerToRawData=0x0200`，节内偏移 `0x50`，文件偏移 `0x200+0x50=0x250`。RVA 是内存布局地址，直接 `seek(0x2050)` 会越过 3072 字节文件末尾。
- **Tiny 头与 IL**：`0x250` 的 `0e`：`0e & 3 == 2` → Tiny 头；`0e >> 2 == 3` → CodeSize=3；头占 1 字节，后 3 字节 IL：`0x251=1f`（`ldc.i4.s`）、`0x252=11/17`（有符号单字节操作数）、`0x253=2a`（`ret`）。`ldc.i4.s` 把 int8 符号扩展为 int32 压栈，`ret` 返回；`0x11`=17、`0x17`=23，选这两个数使指令形式与长度相同、仅操作数不同。
- **工具化定位**：用 `dnfile` 读 `pe.net.mdtables.MethodDef.rows`，按 `Name=='Revision'` 找行 → `Rva`；取节对象并做边界校验（`delta = Rva - VirtualAddress`，`delta+4 <= SizeOfRawData`，`PointerToRawData+delta` 在文件内，且与 `pe.get_offset_from_rva(Rva)` 相等）；再核验字节模式 `0e 1f ?? 2a`。

## 触发条件

- 两份同源 .NET 程序集（同名构建、保留完整元数据）需要判断字节差异属于构建期元数据（MVID 等）还是方法体 IL 变化。
- 有 `dnfile`/PE 解析器与十六进制工具；已知编译条件（示例为 `csc.exe` 14.8.10001.0、Tiny 方法头）。
- 方法足够小（Tiny 头，无局部变量/异常处理）；若是 Fat 头或其他常量指令需重新分析。

## 利用步骤

1. 逐字节比较两份文件，记录差异数量与偏移（示例 17 处：`0x438` 起 16 字节 + `0x252` 一处）。
2. 解析 `Module` 表 `Mvid` → 从 `#GUID` 堆取 16 字节原始值 → 在文件里搜索，确认唯一命中 `0x438`（不要用格式化 GUID 文本搜）。
3. 在 `MethodDef` 表按方法名（`Revision`）找行，读 `Rva`（`0x2050`）。
4. 按节表换算文件偏移（`RVA − 节.VirtualAddress + 节.PointerToRawData = 0x250`），与解析器 `get_offset_from_rva` 交叉验证并做边界检查。
5. 读首字节判头：低两位 `10` → Tiny（高 6 位为代码长度）；`11` → Fat（按 Fat 结构继续，含局部变量/异常处理子句）。
6. 按操作码解码 IL：示例 `0e 1f 11 2a` / `0e 1f 17 2a` → `ldc.i4.s 17/23; ret`；把剩余差异逐一归因。
7. 记下编译器/命令与边界：换编译器时时间戳、方法布局、MVID 都可能不同；本偏移不可硬编码。

## PoC

```python
import dnfile

def method(buf):
    pe = dnfile.dnPE(data=buf)
    try:
        rows = pe.net.mdtables.MethodDef.rows
        m, = [x for x in rows if str(x.Name) == 'Revision']
        s = pe.get_section_by_rva(m.Rva)
        delta = m.Rva - s.VirtualAddress
        if delta < 0 or delta + 4 > s.SizeOfRawData:
            raise ValueError('outside raw section')
        pos = s.PointerToRawData + delta
        if pos + 4 > len(buf) or pos != pe.get_offset_from_rva(m.Rva):
            raise ValueError('bad file offset')
        b = buf[pos:pos+4]
        if b[:2] != b'\x0e\x1f' or b[3] != 0x2a:     # Tiny(0e) ldc.i4.s(1f) ?? ret(2a)
            raise ValueError('unexpected demo method')
        return pos, b
    finally:
        pe.close()

# v1: pos=0x250, b=0e 1f 11 2a (ldc.i4.s 17)
# v2: pos=0x250, b=0e 1f 17 2a (ldc.i4.s 23)
# 其余 16 处差异在 0x438..0x447，即 Module.Mvid 的 GUID 原始字节
```

## 变体与关联

- 关联 [[code-analysis-reverse-windows-dotnet-metadata-token-rva-method-body]]：通用的 Token→表→RID→RVA→文件偏移→Tiny/Fat 头→IL 定位流程（本卡只为其构建差异归因场景）。
- 关联 [[code-analysis-reverse-windows-dotnet-pe-clr-header-metadata-streams]]：`#~`/`#GUID`/`#Strings` 等元数据流与 CLR 头定位是前置知识。
- 变体：`Fat` 头（低两位 `11`，含 flags/size/maxstack/codesize/localvarsigtok 与附加节）或常量指令（如 `ldc.i4`）时需按对应结构重新解码；不同编译器/优化级别会改变时间戳、方法布局与 MVID。
- 边界：MVID 差异本身不代表行为变化；IL 操作数差异也需结合方法语义判断。未经元数据归因的字节差异不能直接下「改了逻辑」的结论，反之亦然。

## 检测与防御

- **分析侧**：比较两版样本时，把差异按「构建元数据（MVID/时间戳）」与「可执行语义（IL/资源等）」分类报告；不要只报差异数或只看某固定偏移。
- **检测侧**：异常构建/被补丁的 .NET 程序集可能呈现「MVID 未变但 IL 被改」或「仅少量 IL 字节改动」；可用文件哈希 + 元数据解析交叉核对，并关注方法体头/代码长度与实际 IL 的一致性。
- **防御侧**：发布物签名与哈希校验；构建流水线记录编译器版本与确定性构建参数，便于区分正常构建差异与篡改。
