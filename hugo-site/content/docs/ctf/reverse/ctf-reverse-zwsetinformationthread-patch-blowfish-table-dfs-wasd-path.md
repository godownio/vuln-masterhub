---
id: ctf-reverse-zwsetinformationthread-patch-blowfish-table-dfs-wasd-path
title: DontEatME：patch ZwSetInformationThread 反调试；一串魔改 Blowfish 只用于生成 dword_4053A8 表；check 按 a/d/s/w 移动坐标并对表取值的 DFS 求唯一路径，再手动求逆魔改 Blowfish 解 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: zwsetinformationthread-patch-blowfish-table-dfs-wasd-path
tags:
- ctf
- reverse
- anti-debug
- blowfish
- dfs
- patch
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1321
  verified_at: '2026-12-16T13:38:10+08:00'
  notes: 已对照原文与 IDA 截图核对：ZwSetInformationThread 反调试 patch、魔改 Blowfish 生成 dword_4053A8 表、a/d/s/w DFS 唯一解 ddddwwwaaawwwddd、手动求逆 Blowfish 得 flag 均与原文一致；修正两处表述；未复测。
url: /docs/ctf/reverse/ctf-reverse-zwsetinformationthread-patch-blowfish-table-dfs-wasd-path/
draft: false
kb_aliases:
- DontEatME 题解
- 魔改 Blowfish 求逆
- wasd DFS 约束路径
- ZwSetInformationThread 反调试 patch
---

## 一句话结论

一道 Windows 逆向题（DontEatME）：开头用 `ZwSetInformationThread`（ThreadHideFromDebugger）反调试，全部 nop/patch 即可；随后一段代码以一个伪随机生成的 key 初始化 Blowfish 并做解密——但直接套标准 Blowfish 不对（**作者魔改了**），它唯一作用是生成表 `dword_4053A8`；check 部分按输入字符 `a/d/s/w` 更新坐标（v34±1、v32±1 并 v35±16），每步要求 `dword_4053A8[v35+v34] == 1` 且不能提前 break，走完 16 步后 `v32==4 且 v34==9` 打印 flag —— 直接 DFS 得唯一解 `ddddwwwaaawwwddd`（100,100,100,100,119,119,119,97,97,97,119,119,119,100,100,100，即 d/w/a）。最后要拿这串“加密后的结果”逆那个魔改 Blowfish（作者手动写逆的 Feistel: `f(x)=t1[a1]+(t2[a2]^(t3[a3]+t4[a4]))`，16 轮）解出 flag。

## 原理

- **反调试**：`ZwSetInformationThread(ThreadHideFromDebugger)` 使调试器脱钩；静态 patch 掉调用（或 nop）即可继续。
- **魔改 Blowfish / dword_4053A8 表**：程序用伪随机序列生成 key 初始化 Blowfish，然后有一段大的解密过程；作者试标准 Blowfish 解不对，说明被魔改（S 盒/t 表或轮函数改过）。这段代码实际效果是**生成 `dword_4053A8` 布尔表**（原文截图 `sub_401260:175` 段：`*(v102-1) ^= v98; *v102 ^= v99; …` 把 qword_404244 的 bitswap 异或展开到 unk_40501A..unk_40503A；再把 `unk_405018` 处的 16-bit 值按位展开写入 `dword_4053A8`（`v107=(v105 & (1<<v106))>>v106; --v106; *v103=v107; ++v103;` 共 16 位一组）。
- **check 逻辑与 DFS**（IDA 伪码）：循环按当前输入字符 switch：
  - `0x61('a')` → `--v111`（对应 python DFS 里的 `v34-=1`）；`0x64('d')` → `++v111`（`v34+=1`）；
  - `0x73('s')` → `++v109`（行）且 `v112 += 16`；`0x77('w')` → `--v109` 且 `v112 -= 16`；
  - 每步 `if (dword_4053A8[v112 + v111] == 1) break;`（撞到 1 就失败退出）；
  - 走完 `if (v109==4 && v111==9 && v110<17)` 则 `sub_4011BD("Congratulations! Here is your flag: flag{%s}", …)`。
  - 用原文 DFS（初值 v32=10, v34=5, v35=160, 每步 get/recover 更新，边界 `dword_4053A8[v35+v34] != 1` 才递归）得**唯一解** 16 字符：`[100,100,100,100,119,119,119,97,97,97,119,119,119,100,100,100]` 即 `ddddwwwaaawwwddd`。
- **逆魔改 Blowfish**：用这 16 字节作为“密文”去逆。作者拿不到魔改细节就直接写逆：Feistel 参数 `key_table`（18 个 dword）+ 四个 S 盒表 `t1..t4`；`f(x): a1=x&0xff; a2=(x>>8)&0xff; a3=(x>>16)&0xff; a4=(x>>24); return t1[a1]+(t2[a2]^(t3[a3]+t4[a4]))`；按 16 轮 `xl ^= key_table[v10]; temp=xl; xl = xr ^ f(xl); xr = temp` 逆推（收尾 `xr^=key_table[0]; xl^=key_table[1]`），对 16 字节按 8 字节块处理，得 `flag{db824ef8605c5235b4bbacfa2ff8e087}`。

## 触发条件

- 拿到 Windows 逆向程序（IDA 可看伪码）；可见 `ZwSetInformationThread`/`ThreadHideFromDebugger` 反调试；有约束式 check 与“看起来不对”的标准算法实现。

## 利用步骤

1. patch 反调试（ZwSetInformationThread 调用 nop 掉 / 改返回值）。
2. 逆出 check 的动态表 `dword_4053A8` 的生成（或直接 dump 运行时内存里的该表）。
3. 按 switch 的四方向（a: v34-1, d: v34+1, s: v32+1/v35+16, w: v32-1/v35-16）与条件 `dword_4053A8[v35+v34]!=1` 写 DFS，找 `v32==4 && v34==9` 的唯一 16 步路径 → `ddddwwwaaawwwddd`。
4. 拿这串字节当密文；在 IDA 里抄出 key_table 与 t1..t4 表（或按魔改算法的轮函数自行求逆），写 16 轮 Feistel 逆函数解密 → 得到 flag。

## PoC

```python
dword_4053A8 = [ ... ]   # 原文列出的 240 余个 0/1（由程序 Blowfish 段生成）
b = [0x61, 0x64, 0x73, 0x77]     # a d s w
v32, v33, v34, v35 = 10, 0, 5, 160
def get(x):
    global v32, v33, v34, v35
    if x == 0x61: v34 -= 1
    if x == 0x64: v34 += 1
    if x == 0x73: v32 += 1; v35 += 16
    if x == 0x77: v32 -= 1; v35 -= 16
def recover(x):
    global v32, v33, v34, v35
    if x == 0x61: v34 += 1
    if x == 0x64: v34 -= 1
    if x == 0x73: v32 -= 1; v35 -= 16
    if x == 0x77: v32 += 1; v35 += 16
ans = [0]*16
def dfs(x):
    global v32, v33, v34, v35
    if x == 16:
        if v32 == 4 and v34 == 9: print(ans)
        return
    for j in b:
        get(j); ans[x] = j
        if dword_4053A8[v35 + v34] != 1: dfs(x + 1)
        recover(j)
dfs(0)      # -> [100,100,100,100,119,119,119,97,97,97,119,119,119,100,100,100]

# 手动逆魔改 Blowfish（f + key_table/t1..t4 均从 IDA 抄出）
def f(x):
    a1 = x & 0xff; a2 = (x & 0xff00) >> 8; a3 = (x & 0xff0000) >> 16; a4 = (x & 0xff000000) >> 24
    return t1[a1] + (t2[a2] ^ (t3[a3] + t4[a4]))
def encrypt(xl, xr):
    v10 = 2
    xr ^= key_table[0]; xl ^= key_table[1]
    for i in range(16):
        pre_xl = xr ^ key_table[v10]; v10 += 1
        xr = f(xr) ^ xl; xl = pre_xl
        xl &= 0xffffffff; xr &= 0xffffffff
    return hex(xl), hex(xr)
a = "64646464777777616161777777646464"        # ddddwwwaaawwwddd hex
for i in range(0, len(a), 16):
    a1, a2 = int(a[i:i+8], 16), int(a[i+8:i+16], 16)
    a1, a2 = encrypt(a2, a1); print(a1[2:-1] + a2[2:-1])
```

说明：PoC 按原文脚本整理（key_table/t1..t4 未抄录，原文有省略）；原文得到 `flag{db824ef8605c5235b4bbacfa2ff8e087}`，本会话未复测。

## 变体与关联

- 关联：[[ctf-reverse-custom-block-cipher-roundkey-memory-recovery]]、[[ctf-reverse-aes256-custom-rcon-key-schedule-decrypt]]（魔改分组算法还原类；反调试面参考同类 anti-debug 卡）。
- 变体：反调试还可用 `CheckRemoteDebuggerPresent`/时间差/Peb.BeingDebugged 等；未知魔改算法可像本例一样“只认轮函数结构（Feistel 16 轮 + 4 个查表）”写通用逆，而不必完全还原实现。

## 检测与防御

- 防御/出题：反调试加壳与魔改密码算法可提高逆向成本但非不可破；校验逻辑最好是单向不可逆（如哈希）而不是可 DP/DFS 求的约束路径。
- 分析：遇到“标准算法解不对”先怀疑魔改（对照 S 盒/常数/轮数）；约束路径题优先想 DP/DFS 而非爆破。
