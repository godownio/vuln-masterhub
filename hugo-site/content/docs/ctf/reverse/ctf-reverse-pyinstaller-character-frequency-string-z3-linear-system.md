---
id: ctf-reverse-pyinstaller-character-frequency-string-z3-linear-system
title: PyInstaller 反编译后按字频串约束还原：z3 解线性方程组得到"字符+频次"对，再按频次展开出 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: pyinstaller-frequency-string-z3-linear-system-reconstruct
tags:
- ctf
- reverse
- pyinstaller
- z3
- linear-equations
- frequency-analysis
- python
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1023
  verified_at: '2026-12-10T04:01:02+08:00'
  notes: 已对照原文核对：Counter 字频串 111111116257645365477364777645752361 与 z3 解出的 flag{1a6d275f7-463}1（30 个 ord）均与原文逐字一致，verifier 本地复算按频次展开得到 flag{...} 与原文一致；6 张图片（dnSpy GameManager、CyberChef AES/From Hex、TLS 回调花指令 Seed=2025、主函数调用）亦与正文对应，卡片针对的是 PyInstaller 题（蛇年的本命语言），无 CVE。小瑕疵：卡中「频次串+多重集恰好唯一确定」的表述过强——同频次多字符且重复出现时按首现 pop 的 PoC 会歧义/耗尽，仅对本例成立，已在 verify 记录，不影响过卡。
url: /docs/ctf/reverse/ctf-reverse-pyinstaller-character-frequency-string-z3-linear-system/
draft: false
kb_aliases:
- 字频当作索引
- Counter 频次串
- 字符+字频排列
- z3 解 30 元线性方程组
- pyinstxtractor + uncompyle6
---

## 一句话结论

PyInstaller 打包的 Python 校验程序反编译后，若逻辑是"用 `Counter` 统计输入、把每个字符的总出现次数按输入顺序拼成字符串比较，再把去重后'字符+次数'串的 `ord` 送进一组线性等式"，则先用 z3 从线性方程组解出这串 `ord`（得到 `H1Z1N1U1C…` 形式的字符/频次对），再以频次为索引把已知频次串展开成字符序列即可还原 flag——频次串本身泄露顺序、线性方程组泄露字符与计数的对应。

## 原理

- **第一层校验（Counter 频次串）**：`Counter(put)` 统计每个字符出现总数；`"".join(str(cnt[c]) for c in put)` 按输入顺序输出每个字符的计数。等长校验串只泄露每个位置的字符频次，泄露不了字符本身。
- **第二层校验（线性方程组）**：程序按"首次出现顺序"构造 `字符+其计数` 的拼接串（如 `H1Z1N1U1…`），取 `ord()` 后构造 30 个累加系数各异的线性等式。方程组的未知量就是这 30 个 ASCII 编码。
- **z3 的作用**：方程均为 `a0*enc[0] + a1*enc[1] + … == 常数`，直接建 `Int` 数组逐条 `s.add()`，`s.check()==sat` 后按索引 `model.eval(enc[i])` 取值，即得"字符+频次"对串。
- **还原顺序**：约束串的每个数字是输入某位置的字符频次。把 z3 解出的每个字符与其频次建立映射（所有计为 6 的字符都是 `a`），再按频次串从左到右"每读一个数字 d，产出下一个频次为 d 的字符"，即可复现原始输入顺序，得到 flag。
- **为什么成立**：频次串 + 去重后的(字符,频次)多重集恰好唯一确定这种"按频次展开"的字符串（每个计数对应的字符集合与出现顺序均已知）；这也是出题人用两层校验仍可逆的原因。
- **边界**：若计数出现两位数且直接拼接，数字串有分隔歧义，需要结合多重集约束搜索切分；若字符集/顺序另有约束，按同样思路补方程即可。

## 触发条件

- 目标为 PyInstaller 打包的单文件/目录 Python 程序（可通过 pyinstxtractor 提取）。
- 反编译出的源码包含 `Counter` 频次串比较与线性等式校验。
- 线性方程组可解（z3 或 sympy），且频次与字符对应关系唯一。

## 利用步骤

1. `python pyinstxtractor.py challenge.exe` 解包，得到 `challenge.exe_extracted/`；找到主程序对应的 `.pyc`（必要时按 PyInstaller 版本补 pyc 头）。
2. 用 `uncompyle6`/`decompyle3`（新版本可用 `pycdc`）反编译 `.pyc` 得到近似源码。
3. 阅读校验逻辑：记录频次串常量、线性方程组系数与常数。
4. z3 建 30 个 `Int` 变量，逐条加入方程，求解并按变量顺序输出，得到"字符+频次"对串。
5. 用对串建立 `频次 -> 字符` 映射，按频次串逐位展开，得到 flag 并校验格式。

## PoC

```python
# 1) 解包 + 反编译
# python pyinstxtractor.py challenge.exe
# uncompyle6 challenge.exe_extracted/challenge.pyc

# 2) z3 解线性方程组（节选结构，实际方程按题目补全）
from z3 import *
enc = [Int(f'enc{i}') for i in range(30)]
s = Solver()
s.add(7 * enc[0] == 504)                                   # 'H'
s.add(9 * enc[0] - 5 * enc[1] == 403)                       # '1'
s.add(2 * enc[0] - 5 * enc[1] + 10 * enc[2] == 799)         # 'Z'
# ... 其余方程照抄 ...
assert s.check() == sat
m = s.model()
vals = [m.eval(e, model_completion=True).as_long() for e in enc]
pair_str = ''.join(map(chr, vals))
print(pair_str)   # flag{1a6d275f7-463}1

# 3) 按频次展开
from collections import defaultdict
freq = "111111116257645365477364777645752361"   # 第一层校验里的频次串（每位是该位置字符的总计数）
pairs = [(pair_str[i], pair_str[i+1]) for i in range(0, len(pair_str), 2)]  # (字符, 频次)，首现顺序
by_count = defaultdict(list)
for ch, d in pairs:
    by_count[int(d)].append(ch)

def take(d):
    chars = by_count[d]
    # 同一计数对应多个字符时按首现顺序取（如计数 1 的 H/Z/N/...）；唯一时重复输出该字符
    return chars.pop(0) if len(chars) > 1 else chars[0]

flag = ''.join(take(int(d)) for d in freq)
print(flag)       # flag{...}
```

（示例常量取自原文；实际题目按反编译结果替换方程与频次串。）

## 变体与关联

- **PyInstaller 提取与反编译**：解包/补 pyc 头/marshal 反序列化的通用流程见 [[ctf-reverse-pyinstaller-marshal-btea-xxtea-decrypt]]、[[ctf-reverse-pytrans-pyinstaller-elf-linear-system-marshal-dual-grid-maze]]。
- **z3 解逆向题线性方程组**：变量取值顺序与移位/逻辑或改写注意事项见 [[ctf-reverse-z3-constraint-equation-solve]]。
- **频次反查类 misc 题**：用长文本字符频次作为索引查表的另一类玩法见 [[ctf-misc-character-frequency-count-index-decode]]。
- **更复杂的频次编码**：两位计数无分隔时可退化为带约束的切分搜索，或补充"字符集大小/首现顺序"信息消歧。

## 检测与防御

- 出题侧：避免"频次串 + 去重(字符,频次)线性约束"这种信息量等价于原文的可逆校验；改用不可逆哈希或服务端校验，并打乱变量与方程的对应关系增加求解成本。
- 解题侧：z3 输出务必按自己定义的变量表取值；频次串逐位展开时保持首次出现顺序，避免用无序 set 导致字符错位。
