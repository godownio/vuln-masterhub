---
id: tools-ghidra-xref-xor-length-prefixed-string-decrypt
title: Ghidra Jython 批量解密调用点 XOR 字符串（Emotet decode_strings）：ECX=密文偏移/EDX=key，首 DWORD 异或得长度后逐 DWORD 异或，回扫 MOV ECX/EDX 并补丁注释
type: scenario
domain: tools
path: tools/ghidra
technique: ghidra-script-xref-xor-length-prefixed-string-call-decrypt
tags:
- ghidra
- jython
- string-decryption
- xor
- malware-analysis
- reverse
- script
- xref
- patch
- obfuscation
- windows
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1330
  verified_at: '2026-12-16T19:27:41+08:00'
  notes: 已对照原文全文与关键截图逐项核对：decode_strings(0x00401b70)共计26处引用、ECX=密文偏移/EDX=key、首DWORD异或得长度后逐DWORD异或并于堆上分配(EAX返回)、最多回溯100条指令的脚本片段(抓MOV ECX/MOV EDX、getInstructionBefore/getInt)、DAT_00410130首DWORD后修补为25 73 5c 25 73及注释%s\%s，均一致；无sources/source_url字段，domain与path首段一致，未含赛事名。原文未声明组件受影响版本，未设置。
url: /docs/tools/ghidra/tools-ghidra-xref-xor-length-prefixed-string-decrypt/
draft: false
kb_aliases:
- Ghidra 批量解密字符串
- decode_strings
- Emotet 字符串解密
- 首 DWORD 异或得长度
- 长度前缀 XOR 加密
- MOV ECX MOV EDX 参数回溯
- Ghidra Script Manager 脚本
- Jython 字符串解密脚本
---

## 一句话结论

样本把所有字符串用一个 `decode_strings` 例程解密：调用点以 x86 寄存器传参，`MOV ECX,<密文偏移>`、`MOV EDX,<XOR key>`，位于该偏移的首个 DWORD 与 key 异或得到长度，其后相应数量的 DWORD 逐个与 key 异或得到明文（堆上分配，EAX 返回明文指针）；在 Ghidra 的 Script Manager 写 Jython 脚本，对全部引用点向前回溯最多 100 条指令抓取 MOV ECX/MOV EDX，即可批量静态解密，并把明文写回二进制、加到注释。

## 原理

- **调用约定（x86）**：每个 `CALL decode_strings` 之前是 `MOV ECX, <密文地址>` 与 `MOV EDX, <key 立即数>`。原文示例：`MOV EDX, 0x77265a3e` / `MOV ECX, DAT_0040fce0` / `CALL decode_strings` / `MOV ESI, EAX`。即 ECX 放加密字符串的偏移，EDX 放 XOR key；函数在堆上新分配内存存放明文，地址通过 EAX 返回。
- **密文格式（自描述长度）**：偏移处的第一个 DWORD 与 key 异或得到字符串长度，随后按该长度对后面相应数量的 DWORD 逐个与 key 异或，还原明文。因为长度写在密文自身，脚本不需要另外知道每个字符串多长。
- **为什么能脚本化批量做**：全样本的字符串解密只走这一个函数（原文重命名后共 26 处引用），且每个调用点参数形态固定（MOV ECX 常量地址 + MOV EDX 常量 key）。Ghidra 提供 `getReferencesTo(toAddr(...))` 枚举引用、`getInstructionBefore(inst)` 逐条向上回溯、`inst.toString()` 做助记符匹配、`getInt(addr)` 读 32 位值，再配合 patch 字节与写注释，就能一次还原全部隐藏字符串，不必逐点动态调试。
- **回溯策略**：原文脚本从调用点向前最多 100 条指令内找 `MOV ECX` 与 `MOV EDX`；因为这类 MOV 不一定紧贴 CALL，窗口设为 100 条。找到 ECX 的指令地址用作注释位置，ECX 操作数地址即密文偏移；EDX 用 `getInt(inst.getAddress().add(1))` 取立即数作为 key。
- **落地方式**：Ghidra 的 Script Manager 可新建 Python（Jython）脚本，保留 `#@category` 等元数据即可在 CodeBrowser 中运行；解密后把明文 patch 回二进制对应字节，并在 MOV ECX 指令处加注释，Listing 里就能直接读到明文。
- **边界**：回溯是启发式；若 key 不是立即数（来自内存/计算）、参数经寄存器中转、或间隔超过 100 条指令会漏掉，需要人工复核；patch 样本前应保留副本。

## 触发条件

- 样本中存在一个被多处调用的字符串解密函数，调用点前用固定寄存器传密文偏移与 key（x86 为 ECX/EDX）。
- 密文在数据段呈“首个 DWORD = 长度 ^ key，后续 DWORD 为密文”的自描述格式，算法为同一 key 的逐 DWORD XOR。
- key 与密文地址在调用点前以 `MOV 寄存器, 立即数/地址` 给出，且距 CALL 不超过约 100 条指令。
- 使用 Ghidra（含 Script Manager 与 Python/Jython 解释器），或把同样逻辑迁移到其他反汇编器脚本。

## 利用步骤

1. Ghidra 新建项目，Import File 导入（脱壳后的）样本，双击在 CodeBrowser 打开；在 Symbol Tree 过滤 `entry` 找入口点。
2. 顺引用找到被多处调用的字符串解密函数（原文重命名为 `decode_strings`，原文地址 0x00401b70 附近），重命名并用 Repeatable Comment 标注 `ecx = offset`、`edx = key`（右键 Comments → Set Repeatable Comment，或 `;`）。
3. 右键 `decode_strings` → References → Show References to，确认调用点清单（原文 26 处）。
4. 打开 Script Manager（工具栏图标或 Window → Script Manager），点击新建脚本图标创建 Python 脚本（如 Test.py，保留 `#@category` 等元数据头）。
5. 脚本逻辑：`refs = getReferencesTo(toAddr(decode_strings_addr))`；对每个引用点，从调用指令开始循环最多 100 次 `inst = getInstructionBefore(inst)`，`"MOV ECX" in inst.toString()` 时记 `comm = inst.getAddress()`、`ecx = inst.getAddress(1)`；`"MOV EDX" in inst.toString()` 时记 `edx = getInt(inst.getAddress().add(1))`，两者都拿到即停。
6. 解密：`length = getInt(ecx) ^ edx`，再对 `length` 个 DWORD 依次 `getInt(ecx.add(4 + 4*i)) ^ edx` 得明文 DWORD。
7. 把明文字节 patch 回 `ecx + 4` 起的相应位置，并在 `comm`（MOV ECX 指令）处写注释（如解密出的格式串 `%s\%s`）。
8. 运行脚本后检查 Listing：MOV ECX 旁显示明文注释、数据区被修补为明文；对未命中的引用点人工跟进。

## PoC

原文截图给出的核心回溯片段（Ghidra Jython，按图意整理）：

```python
# 参数在寄存器 ecx 与 edx；向前最多 100 条指令找 MOV ECX / MOV EDX
i = 0
ecx = 0      # 密文偏移
edx = 0      # xor key
comm = 0     # 注释位置
while (i < 100) and ((ecx == 0) or (edx == 0)):
    inst = getInstructionBefore(inst)
    if "MOV ECX" in inst.toString():
        comm = inst.getAddress()
        ecx = inst.getAddress(1)                # 原文写法：取密文地址
        print("ECX = %s" % ecx)
    if "MOV EDX" in inst.toString():
        edx = getInt(inst.getAddress().add(1))  # 原文写法：取 key 立即数
        print("EDX = %s" % edx)
    i += 1
```

按原文描述整理的解密与回写示意（非原文完整脚本）：

```python
key = edx
length = getInt(ecx) ^ key                        # 首个 DWORD XOR key = 长度
buf = []
for n in range(length):
    v = getInt(ecx.add(4 + 4 * n)) ^ key          # 后续 DWORD 逐个 XOR key
    buf += [chr((v >> (8 * k)) & 0xFF) for k in range(4)]
setBytes(toAddr(ecx.getOffset() + 4), ("".join(buf)).encode())  # 明文写回二进制
setComment(comm, "".join(buf))                    # 在 MOV ECX 处注释明文
```

原文结果示例：调用点 0x0040ca06 处 `MOV EDX, 0x77265a3e` / `MOV ECX, DAT_0040fce0` / `CALL decode_strings` / `MOV ESI, EAX`；另一处调用解密后，DAT_00410130 起点（首 DWORD 之后）字节被修补为 `25 73 5c 25 73`（`%s\%s`），`MOV ECX, DAT_00410130` 旁注释显示 `%s\%s`。原文另附完整脚本。

## 变体与关联

- 关联：[[tools-ida-xor-string-call-arg-backtrack-decrypt]]（IDAPython 版：x64 用 lea rdx 传密文指针、mov r8d 传长度，逐字节 XOR 0x5A；本条是 Ghidra/Jython + x86 ECX/EDX + 首 DWORD 长度前缀 + 逐 DWORD XOR，环境、传参约定与密文格式都不同）。
- 关联：[[code-analysis-reverse-obfuscation-idapython-decompile-feature-match-multi-string-xor-decrypt]]（伪代码特征匹配批量还原“每串一解密函数”的 XOR 混淆）。
- 变体（x64 / 其他约定）：把匹配串换成 `LEA RDX`、`MOV R8D` 等实际寄存器与指令形式。
- 变体（key 非立即数）：key 来自内存或计算时，需在 decode_strings 断点动态读取 ECX/EDX，或先还原 key 的来源再喂给脚本。
- 变体（密文组织）：长度按字节计、多字节轮转或加减常量时，只改解密函数体。
- 工具替换：Ghidra API 与 IDA 对应（getReferencesTo ↔ XrefsTo、getInstructionBefore ↔ prev_head、setComment ↔ set_cmt）。

## 检测与防御

- 检测（分析侧）：数据段存在大量被同一函数引用、首 DWORD 高熵的短块；调用点前固定出现 MOV ECX/MOV EDX 常量序列；解密函数体是 XOR 循环。
- 检测（防守侧）：EDR/内存扫描关注运行时解密出的明文字符串（URL、注册表路径、进程名）以及紧随其后的 API 调用与网络请求；YARA 可匹配这类 XOR 解密例程形态。
- 防御：固定 key 的 XOR 仅提高静态分析成本，不是安全边界；防护自身字符串应使用更强方案并缩小运行时解密范围。
- 分析边界：回溯窗口固定 100 条指令、按字符串匹配助记符可能误命中，需人工抽查；patch 前先备份样本。
