---
id: ctf-reverse-lexicographic-kth-number-prefix-count
title: 超大范围循环的字符串字典序排序取值：把 1..a 按 strcmp 排序后的第 b 个元素用前缀块计数 table=[1,11,111,…] 闭式求出
type: scenario
domain: ctf
path: ctf/reverse
technique: lexicographic-kth-number-prefix-count-closed-form
tags:
- reverse-engineering
- algorithm
- lexicographic-order
- string-compare
- closed-form
- loop-optimization
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1340
  verified_at: '2026-12-17T01:20:08+08:00'
  notes: V1340 已对照原文全文核对：fun(a,b) 生成 1..a 轮换排列、按字符串比较冒泡排序取 r[b-1]、table=[1,11,...] 闭式与原文代码一致；本地对拍 fun(233,144)=228 与暴力一致，边界例 a=233,b=233 闭式 308 vs 暴力 99 亦复现；0xFA730603≈42 亿 无误；卡片无比赛名/题目名。原文未给受影响版本。
url: /docs/ctf/reverse/ctf-reverse-lexicographic-kth-number-prefix-count/
draft: false
kb_aliases:
- 字符串字典序第 b 个
- strcmp 排序第 k 个数字
- 字典序排序 kth 数字
- 前缀块计数 字典序
- 数字字符串字典序 快算
---

## 一句话结论

逆到一个对 1..a（a 可达 40 多亿）建表并按 `strcmp(str(x),str(y))` 排序后取第 b 个元素的函数时，不能直接建表排序；把问题看作“把 1..a 的十进制字符串按字典序排好，求第 b 个数字”，按前缀分块计数（每个前缀下的数量是 111…1 形式的 repunit），即可 O(len(a)) 闭式求出。

## 原理

- 原函数（简化）：`r = [(b+i)%a+1 for i in range(a)]; r.sort(key=strcmp_of_decimal_strings); return r[b-1]`。`r` 是 1..a 的一个排列，排序结果与起始偏移无关，等价于求 1..a 的十进制字符串按字典序排序后的第 b 个元素。
- 直接模拟的代价：文中 a 约 0xFA730603（≈42 亿），建表 + 两层冒泡排序都是数十亿级，内存/时间均不可行（作者的 Python 复现直接挂掉）。
- 字典序的块结构：以 1..999（L=3）为例，1 开头的数分三层：1（1 个）、10..19（10 个）、100..199（100 个），共 1+10+100=111 个；2..9 开头各 111 个。因此第 b 个元素首位 = `(b-1)//111 + 1`（要减 1 因为序号从 1 计），余数 `(b-1)%111` 决定该首位块内的偏移。
- 递归：进入某个前缀后，下一位 0..9 每档的块大小为 11（如 10..19 层：10、100..109 等每个后缀各 11 个）；一般地，剩余长度 r 位的块大小是长度 r 的 repunit `table[r-1] = 1,11,111,…`。每确定一位就 `num = (n-1)//table[i]; n = (n-1)%table[i]; ret += str(num)`，直到余数为 0。
- 关键点：排序比较的是字符串（`"2" > "1000"`），不是数值；且第 b 个是 1-based，实现时要先 `-1`。
- 注意：这是按满块 1..10^L-1 推导的闭式；原题实际取值落在完整前缀块内所以可直接用。

## 触发条件

- 逆到的循环/函数是“对 1..a 的数字按十进制字符串字典序排序后取第 b 个元素”，且 a 大到不能直接建表/排序。
- 比较函数是字符串比较（strcmp），呈现非数值序。
- 只需要还原某个索引位置的元素（或有限个），可接受 O(len(a)) 闭式计算。

## 利用步骤

1. 识别循环语义：第一个循环把 `(b+i)%a+1` 填进数组（1..a 的轮换排列），第二个双层循环对相邻元素按字符串比较交换（冒泡排序），最后返回 `r[b-1]`。
2. 确认排序按十进制字符串字典序（而非数值），确认取第 b 个（b 为 1-based，需按 0-based 偏移 `b-1`）。
3. 用块计数推闭式：1..10^L-1 中每个首位块大小 = repunit(L)；首位 `(b-1)//table[L-1]+1`，余数递归确定后续各位，块大小依次取 `table[L-2], table[L-3], …`。
4. 写出闭式函数，并用小参数暴力排序对拍验证（如 a=233,b=144 → 228）。
5. 把闭式函数代回主流程（后续逐字节解密）。

## PoC

```python
def func(a, b):
    ret = ''
    table = [1,11,111,1111,11111,111111,1111111,11111111,111111111,1111111111,11111111111]
    n = b
    lenth = len(str(a))
    num = (n-1) // table[lenth-1]
    ret += str(num+1)
    n = (n-1) % table[lenth-1]
    if n == 0:
        return int(ret)
    i = lenth - 2
    while True:
        num = (n-1) // table[i]
        n = (n-1) % table[i]
        ret += str(num)
        if n == 0:
            return int(ret)
        i -= 1

# 小规模暴力对拍：a=233,b=144 → 228
def brute(a, b):
    r = [(b+i) % a + 1 for i in range(a)]
    r.sort(key=lambda x: str(x))
    return r[b-1]
```

## 变体与关联

- 变体：求第 k 个/前 k 个、倒序字典序、按其他进制字符串（块大小改成对应进制的 repunit）排序同理。
- 关联：[[ctf-reverse-64bit-mul-mod-recurrence-xor-z3-bitvec]]、[[ctf-reverse-batch-funcn-linear-equations-idapython-z3]] 等“大循环 → 数学化/工具化”思路的同类卡。
- 边界：闭式按满块 1..10^L-1 的块大小推导；若 a 不满 10^L-1，最大前缀块被截断，b 落在截断区时需按 a 修正该块计数（实测 a=233,b=233 时朴素闭式给出 308 而暴力为 99，即此边界）。
- 前提：排序 cmp 必须是字符串比较（`"2">"1000"`），这是使用本技巧的前提。

## 检测与防御

- 分析侧：对 1e9 级以上的循环先问“它是否在构造/排序一个可闭式计算的结构”；用小参数暴力对拍验证闭式。
- 出题侧：若要阻止闭式捷径，可让块大小不自相似（如按哈希/语义排序），或让 a 的截断区成为目标。
