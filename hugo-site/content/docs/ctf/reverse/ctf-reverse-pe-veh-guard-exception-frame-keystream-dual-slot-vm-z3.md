---
id: ctf-reverse-pe-veh-guard-exception-frame-keystream-dual-slot-vm-z3
title: Windows PE 异常驱动状态机逆向：VEH + PAGE_GUARD/自定义 RaiseException(0xE04254xx) 改 RIP 进 landing pad（marker==channel 时 tag 恒等可离线跳过），62×24 帧表按 idx==accepted/magic/CRC-16 XMODEM/marker 校验并用 dword keystream XOR 解密，双槽字节码 VM（parity 切表、op10 混合）→ Z3 位向量求解 26 字节凭证
type: scenario
domain: ctf
path: ctf/reverse
technique: pe-veh-guard-exception-frame-keystream-dual-slot-vm-z3
tags:
- ctf
- reverse
- windows
- pe
- veh
- exception
- vm
- z3
- crc16
- keystream
cve: []
severity: medium
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ctf/reverse/ctf-reverse-pe-veh-guard-exception-frame-keystream-dual-slot-vm-z3/
draft: false
kb_aliases:
- VEH RaiseException 自定义异常码 状态机
- PAGE_GUARD AddVectoredExceptionHandler 逆向
- 帧表 CRC-16 XMODEM keystream 解密
- 双槽字节码 VM parity 切表
- Z3 位向量 符号执行 VM 求解凭证
- ARCHIVED RECORD 诱饵
---

## 一句话结论

无符号、无壳的 PE32+ 控制台程序用异常做控制流：`TlsCallback_0` 注册 VEH 并用 `VirtualAlloc(..., PAGE_READWRITE|PAGE_GUARD)`，`process_frame` 每帧 `RaiseException(0xE0425400 + marker, ...)` 由 handler 改 RIP 进三个 landing pad；当结构校验要求 `marker == channel` 时 tag 表达式恒等，离线建模可直接跳过异常分发。62 条 × 24 字节帧表（`idx==accepted`、`magic`、CRC-16/XMODEM、`marker==ch`）经 dword keystream XOR 解密，产出 26 字节置换、两个槽（216/144 字节）的字节码 VM；把两个槽的 47 个约束转成 Z3 位向量符号执行即解出 26 字符凭证（Wine 下验证输出 `Maintenance authority restored.`）。

## 原理

- **主流程**（main @ 0x140001010）：`fgets(buf, 96, stdin)` → `trim_nl` → `parse_credential(buf, inner)`（0x140001A60）→ `veoh_and_page_ready()`（0x1400021A0）→ `init_state`（0x140001DF0：memset 0xE22、拷 26 字节、`state[534]=0x42`）→ `install_ctrl`（0x140002010）→ `for (i = 62; i--; ) process_frame(&table[i])`（0x140002050；表 0x140015420，每项 24 字节）→ `dump_counters`（guard/custom/landing/transport/accepted/rejected）→ `final_check`（0x140001E40）。
- **输入格式**：`parse_credential` 要求长度 32、前缀 4 个固定字符（原文为赛事前缀，已略）+ `{`、末位 `}`，中间 26 个字符均过 `isalnum`；26 个字符原样复制到 `state[0..25]`（不做 hex 解码）。待求的就是这 26 个字符。
- **final_check 条件**：`state.u16[39] == 56`（接受帧数）、`state.u16[47] == 0`（VM 失败次数）、`state.u16[265] == 216 && state.u16[266] == 144`（槽 0/槽 1 代码长度）、`state[52..77]` 全为 1（26 个位置各被占一次）。
- **异常驱动控制流**：`TlsCallback_0` 用 `AddVectoredExceptionHandler` 注册处理器，并用 `VirtualAlloc` 申请一页 `PAGE_READWRITE|PAGE_GUARD`。`process_frame` 每帧 `RaiseException(0xE0425400 + marker, 0, 4, {payload 的 4 个 dword})`。Handler（0x1400022A0）：收到 `0x80000001`（guard page）→ guard 计数 +1；收到 `0xE04254xx` → custom 计数 +1、保存 4 个参数、修改 RIP 按通道进 landing pad（0x140001F30 / 0x140001FC0 / 0x140002000），三支最终经 0x140001F40 到 0x1400021C0。
- **恒等式让离线建模可跳过异常**：0x1400021C0 校验 landing 通道、异常参数与帧内容后调帧处理器 0x140001B40 并传入 tag：`a3 = marker ^ ((41*marker) ^ 0x5A) ^ (marker + 17)`，要求等于 `sub_140001A50(channel) = channel ^ (channel+17) ^ (41*channel) ^ 0x5A`；当 `marker == channel`（结构校验要求）两边相同，所以离线建模可直接还原后续状态变化，无须模拟异常分发与 landing pad 跳转。
- **帧表 62 × 24 字节（0x140015420）**：`+0 u16 idx`（必须等于「当前已接受帧数」）；`+2 u8 ch`（1=Anode、2=Helix、3=Output）；`+3 u8 marker`（必须等于 ch）；`+4 u16 magic = rol16((idx*0x1357 ^ 0x6D3A) & 0xFFFF, idx & 7)`；`+6 u16 crc`（CRC-16/XMODEM，init FFFF、poly 1021，覆盖 `idx_lo,idx_hi,ch,mk,magic_lo,magic_hi,data[16]`）；`+8 u8[16] data`（密文）。
- **data 解密**：把 data 视为 4 个 dword，分别与 keystream XOR：`v5 = (270549121*mk ^ (magic << 11)) & 0xFFFFFFFF`；`v6 = (idx + part + mk + 2*part) & 0x1F`；`v7 = (2135587861*part ^ 73244475*idx ^ v5 ^ 0x9E3779B9) & 0xFFFFFFFF`；`ks = rol32(v7, v6)`（part=0..3）。
- **校验与计数**：依次检查 `idx == 已接受数`、magic、CRC、`marker == ch`；共接受 56 条、拒绝 6 条；被拒帧位于表内位置 5、15、26、39、51、60（重复 idx、CRC 不符；位置 26 magic 也不符；位置 51、60 的 `marker != ch`）。必须严格按程序处理顺序：按表遍历（`for (i = 62; i--; )` 从表尾向表头），检查通过才 `accepted++`，后续帧用更新后的计数比较 idx。
- **三类帧**：Anode（ch=1）26 条：`dec[0]=1`、`dec[1]=idx`、`dec[2]=flag 中的位置(0..25)`、`dec[4..7]=='TWAT'` → `state[26+idx]=dec[2]`、`state[52+dec[2]]=1`，形成置换 `p[0..25] = [23, 9, 15, 1, 10, 3, 13, 20, 7, 19, 17, 4, 2, 14, 18, 0, 22, 16, 11, 25, 21, 8, 6, 12, 24, 5]`；Helix（ch=2）18 条 → 每条 12 字节字节码追加到槽 0（state[98..313]，合计 216 字节）；Output（ch=3）12 条 → 槽 1（state[314..457]，合计 144 字节）。`idx==43` 时执行槽 0，`idx==55` 时执行槽 1。
- **字节码 VM（0x140001480）**：操作码先单字节 XOR 解码 `n92 = code[pc] ^ key`，`key = state[536+slot]`：`state[536]=T(2)=0x19`、`state[537]=T(3)=0x36`，`T(c) = c ^ (c+17) ^ (41c) ^ 0x5A`。解码表在 0x140016058（按 parity 选表，前 10 项相同）：`a6 b1 c2 d3 e4 f5 86 97 78 69 → op 0..9`；`0x5C → op10`；`0x4B → parity==0 是 op10，parity==1 是 op9`。
- **指令语义**（`acc`/`tmp`/`v11` 8 位，`parity = state[534] & 1`）：op0 `imm=code[pc++]`（<26）`acc=flag[p[imm]]`；op1 `tmp=code[pc++]`；op2 `acc ^= tmp`；op3 `acc += tmp`；op4 `acc=rol8(acc, code[pc++])`；op5 `cond=(acc==imm)`（不等 `state[47]++`）；op6（需 cond）`state[534]=rol8(state[534]^v11,1)`；op7（需 cond）`pc += code[pc++]`；op8 HALT（后须全 0）；op9 `swap(acc,tmp)`；op10 `p1,p2,imm3=code[pc..pc+2]`，`A=flag[p[p1]]`、`B=flag[p[p2]]`，`v11=(rol8(acc,1)^B)+(rol8(A,3)^acc)`（旧 parity 非 0 再 `^= rol8(B,2)`），`acc=rol8(((acc+A)^B), imm3+oldparity)+(v11^0x5D)`，`parity = oldparity ^ (v11>>1) ^ state[534]`。
- **槽结构**：槽 0 24 组、槽 1 16 组，每组 9 字节，主要形式 `op0(位置), op10(位置,位置,rot), op5(期望值), op6`，部分组含 op1/op2/op3/op7；两槽共 47 个约束（40 组比较 + 7 处 `0x4B` 要求 `parity==0`），约束 26 个未知字节，两槽通过 `state[534]` 关联，需连续执行。
- **诱饵**：二进制中另有一条 flag 格式字符串，位于 `ARCHIVED RECORD` 打印里，说明是历史维护记录、不代表当前凭证；作为输入也会被拒绝。

## 触发条件

- 无符号 PE（本例 PE32+、MSVC、7 节、无壳），输入固定格式（32 字符、26 个 alnum 未知），最终由 `final_check` 校验状态。
- 控制流由 VEH + PAGE_GUARD + 自定义异常码驱动，且异常参数与帧内容有可验证的对应关系。
- 状态机由表驱动（帧表、字节码槽），每步校验可由 Python 复现。
- 求解空间可被约束（VM 的 op5 比较、parity 条件、alnum 限制）。

## 利用步骤

1. 用 IDA/Ghidra 定位 main、`parse_credential`、`final_check`、帧表（0x140015420）与异常处理器；记下 `state` 布局（0xE22 字节、state[534] 初始 0x42）。
2. 还原 `TlsCallback_0` / VEH 分支与 landing pad：确认 `marker == channel` 时 tag 恒等，离线模型可跳过异常分发。
3. 按帧表 62×24 结构逐条校验（`idx == accepted`、magic 公式、CRC-16/XMODEM、`marker == ch`），注意处理顺序（从表尾向表头、通过才 `accepted++`）；复现接受 56/拒绝 6（表内位置 5、15、26、39、51、60）。
4. 用 dword keystream XOR 解密 data，按 ch 分派：Anode 生成置换 p[0..25]，Helix/Output 各 12 字节追加到槽 0/槽 1；`idx==43` 执行槽 0、`idx==55` 执行槽 1。
5. 把 VM 指令（XOR 解码、parity 切表、op0..op10）翻成 Python 模型；核对 `state[536]=0x19`、`state[537]=0x36`。
6. 用 Z3 对两个槽做符号执行：`f00..f25` 为 8 位 BitVec，op5 生成等式约束，`0x4B` 处加 `parity==0`，`rol` 用 0..7 的 ite 展开，槽 1 继承槽 0 结束时的符号 `state[534]`，加 26 字符 alnum 限制。
7. 把解出的 26 字符套上输入格式，用 Wine 跑原程序验证：`Maintenance authority restored.` 退出码 0；改末字符 → `Maintenance credential invalid.` 退出码 1。

## PoC

```text
# 帧表项（24 字节）
+0 u16 idx          ; 必须 == 已接受帧数
+2 u8  ch           ; 1=Anode 2=Helix 3=Output
+3 u8  marker       ; 必须 == ch
+4 u16 magic        ; rol16((idx*0x1357 ^ 0x6D3A) & 0xFFFF, idx & 7)
+6 u16 crc          ; CRC-16/XMODEM(init FFFF, poly 1021) over idx_lo,idx_hi,ch,mk,magic_lo,magic_hi,data[16]
+8 u8[16] data      ; 4 个 dword 与 keystream XOR

# keystream
v5 = (270549121*mk ^ (magic << 11)) & 0xFFFFFFFF
v6 = (idx + part + mk + 2*part) & 0x1F
v7 = (2135587861*part ^ 73244475*idx ^ v5 ^ 0x9E3779B9) & 0xFFFFFFFF
ks = rol32(v7, v6)   # part = 0..3
```

```text
# 置换 p[0..25]（Anode 帧写入 state[26+idx]=dec[2]）
[23, 9, 15, 1, 10, 3, 13, 20, 7, 19, 17, 4, 2,
 14, 18, 0, 22, 16, 11, 25, 21, 8, 6, 12, 24, 5]
# 槽 0：216 字节（Helix 18×12）；槽 1：144 字节（Output 12×12）
# VM key：state[536]=T(2)=0x19, state[537]=T(3)=0x36, T(c)=c^(c+17)^(41c)^0x5A
```

```text
# Z3 建模要点
f00..f25 = BitVec(8)；op5 → 等式约束；0x4B → parity==0；
rol8 用 ite 展开 0..7；slot1 继承 slot0 的符号 state[534]；26 个字符 alnum；
```

## 变体与关联

- **变体**：VEH/PAGE_GUARD 也可以只是反调试/混淆噪声（此处靠恒等式简化）；帧表的 rejected 帧会改变 accepted 计数，必须严格按原处理顺序；槽 1 依赖槽 0 的 parity 状态，不能分别求解。
- **关联**：[[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]]、[[ctf-reverse-self-modifying-vm-bytecode-z3-symbolic-execution]]、[[ctf-reverse-vm-bytecode-push-pop-xor-accumulator-password]]、[[ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward]]（其他 VM+Z3 卡）、[[ctf-reverse-cpp-exception-flattening-gdb-rax-dispatch-trace-block-cipher-inverse]]（异常驱动的控制流）。
- **边界**：`parse_credential` 的前缀 4 字符按原文赛事前缀（卡内省略）；`TWAT` magic、CRC/keystream 公式、解码表须按原程序；诱饵 `ARCHIVED RECORD` 字符串不能当凭证。

## 检测与防御

- 防御：校验逻辑不要依赖「异常驱动的状态机 + 可约束的 VM」这种可离线建模的结构；敏感比较可在服务端完成。
- 检测：PE 中出现 `AddVectoredExceptionHandler` + `RaiseException` 自定义码 + `PAGE_GUARD` + 表驱动 + 字节码 VM 时，优先识别为「异常混淆 VM」，按本文方式离线建模。
