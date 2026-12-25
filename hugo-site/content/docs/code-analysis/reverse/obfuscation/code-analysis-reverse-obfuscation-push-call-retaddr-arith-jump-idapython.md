---
id: code-analysis-reverse-obfuscation-push-call-retaddr-arith-jump-idapython
title: push imm; call 混淆函数（返回地址 + 0x101 − imm）跳转混淆：按固定机器码定位、XrefsTo 找调用点，IDAPython 批量 NOP 后改写为 E9 jmp
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: push-call-retaddr-arith-jump-obfuscation-idapython
tags:
- reverse
- obfuscation
- idapython
- x86
- jump-obfuscation
- patch
- windows
- malware-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1528
  verified_at: '2026-12-22T12:03:47+08:00'
  notes: 已对照原文与图核对：sub_41CCBC 反汇编、29 字节特征（已由 24 字节更正为 29 字节）、XrefsTo 19 处、to_ea=返回地址+0x101-imm、NOP push..call 后写 E9 rel32 均一致；按图4 将示例 push 操作数由 6D6h 更正为 6DF6h（0x41B4FD+0x101-0x6DF6=0x414808 与 jmp 目标吻合）；PoC 为原文脚本等价整理；dedup 复核非同链
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-push-call-retaddr-arith-jump-idapython/
draft: false
kb_aliases:
- push+call 跳转混淆
- 跳转混淆去除
- 混淆函数 sub_41CCBC
- 返回地址算术跳转混淆
- push imm call 混淆
- IDAPython 跳转混淆还原
---

## 一句话结论

样本把每条跳转改写成 `push <imm>; call <混淆函数>`：该混淆函数取 `[esp+8]`（返回地址）加 0xFF、减 `[esp+0xC]`（push 的立即数）、再 +2，写回返回地址槽后 `retn 4`，等价于跳到 `返回地址 + 0x101 − imm`。因混淆函数机器码固定（29 字节），可用 IDAPython 在代码段按字节特征搜出它，`XrefsTo` 找全部调用点，回退一条取 `push imm`，按上述公式算出真实目标，把 `push` 到 `call` 的区间 NOP 掉并在 `call` 处写 `E9 rel32` 直接跳到目标，从而批量还原控制流。

## 原理

- **混淆函数行为**（原文 `sub_41CCBC`）：`push ecx; push edx; mov edx,[esp+8+arg_0]; mov ecx,[esp+8]; add ecx,0FFh; sub ecx,edx; inc ecx; inc ecx; mov [esp+8],ecx; pop edx; pop ecx; retn 4`。
  - 入口栈：`[esp]=返回地址`、`[esp+4]=arg_0`（call 前的 push 立即数）；两次 push 后 `[esp+8]=返回地址`、`[esp+0xC]=arg_0`。
  - 计算 `ecx = 返回地址 + 0xFF − arg_0 + 2 = 返回地址 + 0x101 − arg_0`，写回 `[esp+8]`（返回地址槽），`retn 4` 弹出它跳走并清掉参数。
  - 所以每个调用点 `push imm; call 混淆函数` 的真实目标 `to_ea = 返回地址 + 0x101 − imm`（返回地址 = call 的下一条指令地址）。
- **固定特征**：代码中有多处混淆函数，函数体完全相同，十六进制为 `51 52 8B 54 24 0C 8B 4C 24 08 81 C1 FF 00 00 00 29 D1 41 41 89 4C 24 08 5A 59 C2 04 00`，可在代码段按此模式定位（原文 `findConfusionBinary`）。
- **批量还原思路**：对每个混淆函数 `XrefsTo` 得到调用点（原文 19 处，如 `.text:00404C5E`、`sub_4055A3+37` 等）；`PrevHead(call)` 应是一条 `push imm`（`GetOpType(addr,0)==5` 立即数）；`NextHead(call)` 即返回地址；算 `to_ea` 后，把 `push` 到 `call` 之间 NOP（`x86_nop_region`），在 `call` 的位置写 `E9 rel32`（`rel32 = to_ea − jmp_ea − 5`）。
- **为什么有效**：混淆只是把直接 `jmp` 拆成"函数调用 + 返回地址算术"，语义仍是跳到 `to_ea`；改回 `E9 jmp` 后控制流等价，IDA 也不再因 `retn` 动态改写返回地址而报 `sp-analysis failed`、把后续代码当数据。

## 触发条件

- 目标样本存在 `push imm; call <固定混淆函数>` 形式的跳转混淆，且混淆函数机器码与上文一致（或可按同样方式分析其算术）。
- 有 IDA 数据库/反汇编环境（IDAPython 可用）；调用点前的 push 为紧邻的立即数压栈。
- 需要静态还原控制流以继续分析（非执行样本）。

## 利用步骤

1. 在 IDA 中打开样本，定位一处 `push imm; call sub_XXXX`，反汇编确认混淆函数体与 29 字节特征一致（原文 `sub_41CCBC`）。
2. 在代码段搜索特征字节 `51 52 8B 54 24 0C 8B 4C 24 08 81 C1 FF 00 00 00 29 D1 41 41 89 4C 24 08 5A 59 C2 04 00`，收集全部混淆函数地址。
3. 对每个混淆函数 `XrefsTo` 枚举调用点；`PrevHead` 取前一条指令，确认是 `push imm`（`GetOpType(...,0)==5`），取立即数 `imm`；`NextHead` 取返回地址。
4. 计算 `to_ea = 返回地址 + 0x101 − imm`（原文脚本里封装为 `myfun(push_arg, ret_arg)`，文中未给出函数体，公式由混淆函数反汇编推得）。
5. `NOP` 掉 `push` 到 `call` 之间的字节，在 `call` 起始处写 `E9 rel32` 跳到 `to_ea`；重复到所有调用点。
6. 在 IDA 中重新分析（`C` 转代码），确认跳转目标处的有效指令恢复（原文去混淆前后对比：`push 6DF6h; call sub_41CCBC` → `jmp loc_414808`；返回地址 0x41B4FD + 0x101 − 0x6DF6 = 0x414808，与公式吻合）。

## PoC

原文 IDAPython 脚本（节选，Python 2 风格）：

```python
def process_jmp(push_ea, to_ea):
    i = idautils.DecodeInstruction(push_ea)
    if i.get_canon_mnem() == 'push':
        jmp_start_ea = NextHead(push_ea)          # call 指令地址
        code_distance = to_ea - jmp_start_ea - 5
        print '%x :jmp to: %x delta:%x' % (jmp_start_ea, to_ea, code_distance)
        x86_nop_region(push_ea, jmp_start_ea)      # NOP 掉 push..call 之前
        code_distance = code_distance & 0xffffffff
        code_distance = '%08x' % code_distance
        ret_str = []
        temp_buf = code_distance[::]
        for i in range(len(code_distance)/2):
            ret_str.append(temp_buf[-2:])
            temp_buf = temp_buf[:-2:]
        buf = binascii.unhexlify('E9%s' % ''.join(ret_str))
        idaapi.patch_many_bytes(jmp_start_ea, buf)  # 在 call 处写 E9 rel32

if __name__ == "__main__":
    for confusion_fun in findConfusionBinary():     # 按 29 字节特征搜混淆函数
        for x in XrefsTo(confusion_fun, flags=0):
            addr_push = idc.PrevHead(x.frm)
            if GetMnem(addr_push) == 'push' and GetOpType(addr_push, 0) == 5:
                push_arg = int(GetOpnd(addr_push, 0).strip('h'), 16)
                ret_arg = NextHead(x.frm)           # call 的下一条 = 返回地址
                to_ea = myfun(push_arg, ret_arg)    # = ret_arg + 0x101 - push_arg
                process_jmp(addr_push, to_ea)
```

混淆函数反汇编（原文图）：`push ecx; push edx; mov edx,[esp+8+arg_0]; mov ecx,[esp+8]; add ecx,0FFh; sub ecx,edx; inc ecx; inc ecx; mov [esp+8],ecx; pop edx; pop ecx; retn 4`。

说明：`findConfusionBinary`/`myfun`/`x86_nop_region` 为原文脚本引用的辅助函数，正文未给出定义；`myfun` 的公式由混淆函数反汇编推导。未执行原文样本。

## 变体与关联

- 关联：[[code-analysis-reverse-obfuscation-call5-retaddr-jump-eb-e9-rebuild]]（`call $+5` 自取地址 + add 改返回地址的花指令）、[[code-analysis-reverse-obfuscation-call5-add-esp-jnz-jz-pop-jmp-eax-junk]]（call $+5 + add [esp] 型）——同为"改写返回地址实现跳转"的思路；本卡是**独立混淆函数** + `push imm; call` 的形态，目标由 `返回地址 + 0x101 − imm` 算出。
- 变体：混淆函数可能换成不同的算术常量/指令序列（如 `add ecx, const; sub ecx, edx`），按反汇编重算公式即可；也可用模拟执行（Unicorn）批量求目标再 patch。
- 变体：若不改代码，可在动态调试时让混淆函数照常执行，或对混淆函数下断点记录目标。
- 边界：调用点前不是紧邻 `push imm`（如 `push reg`、`lea` 后 push）时脚本会跳过，需单独处理。

## 检测与防御

- 检测（分析侧）：`push imm; call` 后跟 `retn`/`retn 4` 且被调函数以 `add reg, imm; sub reg, reg; inc; inc; mov [esp+..],reg; retn` 改写返回地址的模式；同一函数被大量 `call` 且调用点后指令立即"断流"（`sp-analysis failed`）。
- 防御（对抗分析）：混淆只提高静态分析成本，可被特征搜索 + 脚本批量还原；可结合 SMC/反调试（原文提到样本另有 SMC 等，本卡不涉及）。
- 分析建议：patch 前保留原始字节；批量 patch 后核对 `to_ea` 落在有效指令边界。
