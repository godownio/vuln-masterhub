---
id: ctf-reverse-angr-obfuscated-opcode-scan-auto-avoid-list
title: 强混淆逆向题的 angr avoid 自动提取：按失败分支机器码字节特征（mov ecx,0 = B9 00 00 00 00、双字节 nop 66 90）扫 ELF 生成 avoid 列表
type: scenario
domain: ctf
path: ctf/reverse
technique: angr-obfuscated-opcode-byte-scan-auto-avoid-list
tags:
- ctf
- reverse
- angr
- symbolic-execution
- obfuscation
- avoid
- opcode-scan
- claripy
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1349
  verified_at: '2026-12-17T07:32:24+08:00'
  notes: 已对照原文全文与6张图片核对：例1 扫描 B9 00 00 00 00（mov ecx,0）生成 avoids、blank_state(0x400646) 在 0x606000 存 BVS 并设 rdi、19 字节 0x30..0x7f 约束、find=0x405a6e；例2 扫描 66 90（xchg ax,ax）并过滤偏移>=0x3a7e、entry_state(stdin=BVS 100 字节)、And(c<=~,c>=空格) 可打印约束、find=0x403a40、found.posix.dumps(0) 输出乱码并伴随 Concretizing symbolic length 警告，均与原文及图片一致；原文两道例题的赛题名/题名未写入卡片；无 CVE，无组件版本未设 affected_versions；未本地执行 angr 脚本。
url: /docs/ctf/reverse/ctf-reverse-angr-obfuscated-opcode-scan-auto-avoid-list/
draft: false
kb_aliases:
- angr avoid 自动提取
- 混淆题 avoid 地址批量扫描
- 机器码特征扫描 avoid
- B9 00 00 00 00 avoid
- 66 90 nop avoid
- 混淆二进制符号执行
---

## 一句话结论

面对强混淆、失败路径极多的逆向题，可先对 ELF 做机器码字节扫描自动生成 angr 的 avoid 地址列表（失败分支固定出现 `mov ecx, 0` 的机器码 `B9 00 00 00 00`，或 2 字节 NOP `66 90` 即 `xchg ax, ax`，文件偏移 + 基址即 avoid 地址），再交给 `simulation_manager.explore(find=成功地址, avoid=avoids)` 并给输入加可打印字符约束，几分钟内解出 flag，无需人工去混淆。

## 原理

- **混淆题的结构**：这类题用大量顺序干扰块把控制流拉成一条超长线性链（IDA Graph overview 是一条细长的线），只有一条路径通向成功，其余都是失败/干扰分支；人工去混淆或动态调试都费时。
- **avoid 列表的必要性**：angr `explore` 的 `avoid` 参数在状态到达这些地址时将其剪除，不给或给不全就会路径爆炸或停在错误分支；失败分支数量很多，手工逐条找不现实。
- **用机器码特征批量提取**：失败块里重复出现同一段固定机器码：
  - 例 1：每个错误分支有 `mov ecx, 0`，机器码 `B9 00 00 00 00`。循环 `data.find(b'\xB9\x00\x00\x00\x00', idx+1)`，把每个偏移加基址 0x400000 得到全部 avoid 地址。
  - 例 2：失败块里有 2 字节 NOP `66 90`（`xchg ax, ax`）。搜索 `b'\x66\x90'`，只保留偏移 ≥ 0x3a7e 的地址作为 avoid（过滤掉前面的无关匹配）。
- **符号输入建模**：
  - 例 1 用 `blank_state(addr=0x400646)` 从校验逻辑中途开始，把 `claripy.BVS('flag', 20*8)` 存到 BSS 缓冲 0x606000（`state.memory.store(buf, flag, endness='Iend_BE')`）并设 `state.regs.rdi = buf`，对 19 字节加 `0x30..0x7f` 可打印约束；`explore(find=0x405a6e, avoid=avoids)` 后 `found.solver.eval(flag, cast_to=bytes)`。
  - 例 2 用 `entry_state(stdin=flag)`（100 字节 BVS），逐字节加 `state.solver.And(c <= '~', c >= ' ')`，`explore(find=0x403a40, avoid=avoids)`，`found.posix.dumps(0)` 取出 stdin 内容。
- **为什么成立**：混淆不改变语义，angr 在 VEX IR 上执行并求约束；avoid 剪枝后只剩通往 find 的路径，claripy 求解即得 flag，从而绕过人工去混淆。
- **注意**：例 2 跑出的结果是乱码样字符串（angr 警告 “Concretizing symbolic length”），说明 find 处打印的约束并不唯一/约束给得不够，需核对约束与 find 地址；原文也只展示了输出。

## 触发条件

- 二进制存在大量同类失败分支，且它们带有可识别的固定机器码字节模式。
- 程序无复杂系统调用/外部依赖，路径可符号执行（线性校验、输入可打印）。
- 已知成功分支地址（find）与输入缓冲位置/调用约定，或可直接 `entry_state(stdin=...)`。

## 利用步骤

1. IDA 看控制流，定位成功的 find 地址（打印 flag 的分支），观察失败分支的固定指令前缀（如 `mov ecx, 0` → `B9 00 00 00 00`，或 `66 90`）。
2. 脚本扫描文件字节生成 avoid 列表（`0x400000 + index`，必要时按地址范围过滤）。
3. 建模输入：`blank_state` + 在固定缓冲写入 claripy BVS 并设参数寄存器；或 `entry_state(stdin=BVS)`。
4. 加可打印字符约束，`explore(find=..., avoid=avoids)`，取 found 状态 eval/dumps 得到 flag。
5. 结果不合法（乱码/不唯一）时，检查约束范围、字节序、长度与 find 地址。

## PoC

```python
import angr, claripy

def auto_avoids(path, pattern, base=0x400000, min_off=0):
    data = open(path, 'rb').read()
    out, idx = [], 0
    while True:
        idx = data.find(pattern, idx + 1)
        if idx == -1:
            break
        if idx >= min_off:
            out.append(base + idx)
    return out

# 例 1：失败分支 mov ecx,0 -> B9 00 00 00 00；blank_state + 手工布置符号缓冲
avoids = auto_avoids('./bin1', b'\xB9\x00\x00\x00\x00')
p = angr.Project('./bin1')
flag = claripy.BVS('flag', 20 * 8, explicit_name=True)
st = p.factory.blank_state(addr=0x400646,
                           add_options={angr.options.LAZY_SOLVES})
st.memory.store(0x606000, flag, endness='Iend_BE')
st.regs.rdi = 0x606000
for i in range(19):
    st.solver.add(flag.get_byte(i) >= 0x30)
    st.solver.add(flag.get_byte(i) <= 0x7f)
simgr = p.factory.simulation_manager(st)
simgr.explore(find=0x405a6e, avoid=avoids)
print(simgr.found[0].solver.eval(flag, cast_to=bytes))

# 例 2：失败分支双字节 nop 66 90；entry_state + stdin 符号化
avoids2 = auto_avoids('./bin2', b'\x66\x90', min_off=0x3a7e)
p2 = angr.Project('./bin2')
flag2 = claripy.BVS('flag', 100 * 8)
st2 = p2.factory.entry_state(stdin=flag2)
for c in flag2.chop(8):
    st2.solver.add(st2.solver.And(c <= ord('~'), c >= ord(' ')))
ex = p2.factory.simulation_manager(st2)
ex.explore(find=0x403a40, avoid=avoids2)
print(ex.found[0].posix.dumps(0))
```

## 变体与关联

- 同类 angr 技巧卡：[[ctf-reverse-angr-symbolic-registers-manual-stack-input]]、[[ctf-reverse-angr-symbolic-dynamic-memory-fake-pointer]]、[[ctf-reverse-angr-simfile-symbolic-file-input]]、[[ctf-reverse-angr-constraints-avoid-path-explosion]]、[[ctf-reverse-angr-entry-state-stack-ciphertext-constraint]]。
- 变体：失败分支特征也可以是日志函数调用、错误字符串引用、`int 3`、固定常量等；用 IDAPython 按指令助记符/操作数收集（`mov ecx, 0`）比裸字节模式更稳健，字节模式法在存在多处相同字节序列时需按地址范围过滤。
- 变体：若混淆器加入反符号执行或强非线性，可考虑 concolic/具体化混合执行或先做去混淆。

## 检测与防御

- 出题侧：避免所有失败分支共享同一机器码前缀；加入依赖外部输入/时间、非线性或反符号执行逻辑提高 angr 成本。
- 分析侧：确认基址与文件偏移换算（No PIE 常见 0x400000 + file offset；PIE/段偏移不同需按节换算）；不要把 find 前必须经过的正常分支误当 avoid。
