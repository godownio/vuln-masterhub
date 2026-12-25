---
id: ctf-reverse-frida-global-error-counter-oracle-paired-sextet-brute
title: 类 base64 六位分组 + 成对校验题的 Frida 全局错误计数侧信道：按计数下降贪心恢复 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: frida-global-error-counter-oracle-paired-sextet-brute
tags:
- ctf
- reverse
- frida
- side-channel
- brute-force
- instrumentation
- base64
- rust
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:35:44+08:00'
  notes: 已对照原文与2张图片核对：六位分组、check成对比较与错误对使全局计数+2、最终判零一致；hook地址为占位，原文未还原完整Rust变换，confidence=medium合理；已按规则清除正文中的比赛名前缀
url: /docs/ctf/reverse/ctf-reverse-frida-global-error-counter-oracle-paired-sextet-brute/
draft: false
kb_aliases:
- sedRust_happyVm
- happyVm
- Frida 错误计数爆破
- 全局计数器 oracle
- 六位分组校验爆破
- 成对数据 check 爆破
- Rust 逆向爆破
---

## 一句话结论

校验逻辑先把输入做"类 base64"的六位分组（每 3 字节拆成 4 个 6-bit 值），再把这些 6-bit 值两两打包加常量送进 22 个 check 函数与目标值比较；任一 check 不匹配就让一个全局计数器 `+= 2`，全部通过时该计数器为 0。与其读懂整段 Rust 变换，不如用 Frida hook/读取这个全局错误计数器，对候选输入比较计数值：能让计数下降的字符/分组就是正确前缀，按 6-bit 窗口组合贪心推进即可恢复 flag。

## 原理

- **输入变换与校验分离**：目标（Rust 编写，反编译可读性差）先把输入按 3 字节一组拆成 4 个 6-bit 值（`char1>>2`、`((char2>>4)|(16*char1))&0x3F`、`((char3>>6)|(4*char2))&0x3F`、`char3&0x3F`，即标准 base64 的 sextet 抽取，只是存的是查表前的原始 6-bit 值），随后把相邻的 6-bit 值打包（`(a<<8)+(b<<16)-常量`）逐个送入 check 函数。
- **全局错误计数器**：每个 check 函数在输入对与目标值不符时执行两次 `++data[1052]`（等价于每错一对 +2）；文章通过在该全局数据位置下断点，确认只有 check 会修改它；程序最后检测该计数器是否为 0，为 0 即 flag 正确。
- **侧信道 oracle**：计数器是全局可读的整数，且在进程内实时累计——不必还原 22 个目标常量与变换算法；只要比较不同候选输入下计数器的值，计数更小意味着有更多 6-bit 对匹配。这是"把校验状态变量变成打分函数"的典型插桩侧信道。
- **按六位窗口恢复字符**：由于每个字符字节由相邻的两个 6-bit 值拼回（`k1 = i<<2 | j>>4`、`k2 = (j&0xf)<<4 | x>>2`、`k3 = (x&3)<<6 | y` 这类组合），按位置枚举 6-bit 值对（i,j,x,y），筛选 `32<=char<=126` 的组合，使计数下降的候选即为当前正确字符/分组；从已知前缀（如 `prefix{`）与已知尾部开始，逐段向右推进。
- **为什么可行**：错误计数与正确匹配数量单调相关（每匹配一对少加 2），且算法对输入无随机化、无整体哈希/常量时间比较；Frida 能直接读目标内存/挂函数，绕开反编译理解成本。
- **边界**：若校验统一比较后只返回成败（无中间计数器）、计数器被混淆/清零、或一次 check 依赖非线性聚合，计数可能不单调，需要换 hook 点（每次 check 后读、比较函数入口参数）或改用符号执行。

## 触发条件

- 校验过程存在可按输入累计、可读的全局/静态状态（错误计数、匹配计数、循环索引等），且最终以该状态判定成败。
- 输入经过可分割的编码（如每 3 字节 → 4 个 6-bit 值），使局部改动只影响局部 check，便于逐段推进。
- 能 attach Frida（或等价调试器/内存读取手段）定位并读取该变量；目标可重复启动或可复用进程。
- 已知 flag 长度/字符集/固定前后缀，或有可用的成功判定 oracle。

## 利用步骤

1. 运行目标确认输入规模与成功提示；在 IDA/Ghidra 中找"比较结果/失败计数"的全局变量，交叉引用确认唯一写点（本例 check 函数内的 `++data[1052]`）与最终判零逻辑。
2. 写 hook：`Interceptor.attach` 到 check 函数入口/计数器写入点，或在固定时机 `Memory.readU32` 读计数器，把值 `send()` 给 Python。
3. Python 驱动：启动目标 → `frida.attach` → 加载 hook → 写入候选输入 → 读取计数器（必要时结束/重启进程）。
4. 从已知前缀开始，按 6-bit 分组枚举相邻两个 6-bit 值（i,j），重建 3 个候选字符，过滤不可打印组合，比较计数器：保留使计数下降 2 的倍数的候选，逐段向右推进；尾部已知则从右向左同样处理。
5. 全部位置收敛后用原始程序验证 flag；若某段计数并列，扩大上下文（多枚候选一起枚举）或改 hook 点重测。

## PoC

```javascript
// hook.js：读取全局错误计数器（地址/偏移均按目标重定位，这里为占位）
// 计数器地址可通过“在最终判零的数据处下断点、追溯唯一写点”确定
const COUNTER = ptr('0x0000000000443350');   // 占位：全局错误计数器地址
Interceptor.attach(ptr('0x000000000040A440'), {  // 占位：check 函数或计数写入点
  onLeave(retval) {
    send(COUNTER.readU32());                 // 把当前错误计数发给 Python
  }
});
```

```python
# 每候选输入启动一次目标并读取计数器，计数下降即保留（骨架）
import frida, subprocess

def probe(flag: str) -> int:
    p = subprocess.Popen([TARGET], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    session = frida.attach(TARGET)
    script = session.create_script(open('hook.js').read())
    result = {}
    script.on('message', lambda m, d: result.__setitem__('n', m['payload']))
    script.load()
    p.stdin.write(flag.encode()); p.stdin.close(); p.wait()
    session.detach()
    return result.get('n', 1 << 30)

flag = list("prefix{" + "?" * 26 + "}")       # 已知前后缀（前缀长度按题）
for pos in range(7, len(flag) - 1, 2):
    best = None
    for a in range(64):                         # 枚举两个 6-bit 值
        for b in range(64):
            c1 = (a << 2) | (b >> 4)            # 由 sextet 重建可打印字符（组合方式按题）
            c2 = (b & 0xF) << 4
            if not (32 <= c1 <= 126 and 32 <= c2 <= 126):
                continue
            cand = flag.copy(); cand[pos], cand[pos + 1] = chr(c1), chr(c2)
            n = probe(''.join(cand))
            if best is None or n < best[0]:
                best = (n, ''.join(cand))
    flag = list(best[1])
```

说明：hook 地址、全局变量偏移与字符组合方式需按目标二进制重定位；原文脚本以计数减少量作为逐段筛选条件，未还原完整变换算法。

## 变体与关联

- 插桩侧信道的其他形态：[[ctf-reverse-vm-instrumentation-instruction-count-bruteforce]]（Frida/Pintools 统计 VM 指令数）、[[ctf-reverse-exit-code-index-oracle-byte-brute]]（patch 成 `exit(匹配长度)` 用返回码）、[[ctf-reverse-frida-active-call-timeout-bruteforce-seed-patch]]（Frida 主动调用 + 超时）。
- 变体：计数器不可读时，hook 比较函数的参数寄存器，直接观察"当前比较的两个值"；或用 angr 对"计数为 0"建模符号执行。
- 边界：常量时间比较/整体哈希、计数器被清零或加密、check 之间强耦合时，逐段贪心失效。

## 检测与防御

- 题目的防御（出题视角）：校验结果只暴露单一成功/失败，不保留可读的全局错误计数；对整段输入做哈希后一次性比较；关键状态放局部变量或做混淆；加反调试/反插桩。
- 解题侧判断：Frida/动态插桩优于硬啃反编译；先找"最终判定变量"及其唯一写点，再构造打分 oracle。
- 通用检测：生产软件中可通过内存扫描/插桩观察校验计数器，泄露"匹配进度"（等价于 padding oracle 的逐字节预言机），敏感校验应使用常量时间实现。
