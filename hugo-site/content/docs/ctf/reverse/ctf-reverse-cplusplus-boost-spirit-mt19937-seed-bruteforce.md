---
id: ctf-reverse-cplusplus-boost-spirit-mt19937-seed-bruteforce
title: C++ boost 校验逆向：boost::spirit 解析 "a@b#c" + boost::mt19937 种子枚举（拷贝构造保留状态）+ 与/或笔误多解与 md5 唯一化
type: scenario
domain: ctf
path: ctf/reverse
technique: boost-spirit-parse-mt19937-seed-bruteforce-copy-state
tags:
- ctf
- reverse
- cpp
- boost
- spirit
- mt19937
- seed-brute
- copy-construct
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1288
  verified_at: '2026-12-15T05:27:22+08:00'
  notes: 已对照原文 C++ 源码片段核对 spirit 解析与 mt19937 种子枚举（拷贝构造保留状态）逻辑；未本机复现爆破。
url: /docs/ctf/reverse/ctf-reverse-cplusplus-boost-spirit-mt19937-seed-bruteforce/
draft: false
kb_aliases:
- boost::spirit 输入解析
- boost::mt19937 种子爆破
- mt19937 拷贝构造保留状态
- boost 随机数 seed 枚举
- C++ 三道 check 逆向
---

## 一句话结论

C++ 题用 `boost::spirit::qi` 把输入按 `ushort @ ushort # ushort` 解析成 `num1@num2#num3`，随后 `boost::mt19937 rng(num)` 以 `num`（≤111）为种子、`discard(num % 12)` 后**拷贝构造** `rng_`（拷贝保留当前状态而非重置），再 `discard(num / 12)` 并检查 `rng_() == 3570126595`；只需在 0..111 内枚举种子即可找到满足条件的 num（原文期望 78）；最后一关因 `&&` 误写（应为 `||`）导致多解，靠 md5 保证唯一。

## 原理

- **解析（boost::spirit qi）**：`ushort_[ref(num1)=_1] >> char('@') >> ushort_[ref(num2)=_1] >> char('#') >> ushort_[ref(num3)=_1]`，`parse` 失败或 `first != end` 则 `_exit(0)`。输入形如 `num1@num2#num3`。
- **随机数 check**：
  ```cpp
  void boostFunc(unsigned short& num) {
      if (num > 111) _exit(0);
      boost::mt19937 rng(num);            // 以 num 为种子
      rng.discard(num % 12);
      boost::mt19937 rng_(rng);           // 拷贝构造：完全保留引擎当前状态（IDA 里是 memcpy）
      rng_.discard(num / 12);
      if (rng_() != 3570126595) _exit(0);
      num -= (rng_() % 45);
  }
  ```
  - mt19937 的种子状态可爆破（num ≤111 仅 112 种）；原注释“预期的 num 是 78”。
  - **拷贝构造保留状态**是易错点：`rng_` 继承 rng discard 后的状态，不是回到初始 seed 状态。
  - 通过后 `num` 被引用修改（二次随机数 `%45` 后相减）。
- **第三关笔误**：`if ((res.num3 % res.num1 != 12) && (res.num3 / res.num1) != 3)` 本意是 `||`，写成 `&&` 后变成“两条件都得满足才失败”？实际使满足右侧 `num3/num1==3` 即可通过；`3*34+12=114` 是预期解；作者用 md5 输出保证唯一解。
- **中间第二关**：原文称“没什么好说的”（未展开）。

## 触发条件

- Windows/Linux 上由 MSVC/gcc 编译的 C++ boost 程序（`boost::spirit`、`boost::mt19937` 可在 `nm`/字符串里识别）。
- 输入为可解析的 `a@b#c` 三数字格式。
- 种子/约束在可枚举范围（num ≤111）。

## 利用步骤

1. IDA 认函数：spirit 模板代码量大，可直接看 `ushort_`、字符常量 '@' '#' 与 `mt19937` 的 624 状态数组构造。
2. 写小 C++/python 复现 `boost::mt19937(num)`、discard、拷贝构造再 discard，爆破 num∈[0,111] 使 `rng_()==3570126595`（得 78）。
3. 解开最后一关方程（num3/num1==3 等，或直接照 md5 校验）。
4. 组装输入 a@b#c 提交拿 flag。

## PoC

无完整 PoC（原文只给 C++ 源码片段与说明；未贴完整 exp 输出）。爆破逻辑：

```cpp
for (unsigned short num = 0; num <= 111; num++) {
    boost::mt19937 rng(num);
    rng.discard(num % 12);
    boost::mt19937 rng_(rng);          // 保留状态
    rng_.discard(num / 12);
    if (rng_() == 3570126595) { /* num 命中，例如 78 */ }
}
```

## 变体与关联

- mt19937 相关：[[ctf-crypto-mt19937-truncated-output-gf2-linear-recovery]]、[[ctf-reverse-ransomware-xor-crc32-mt19937-keystream]]（MT19937 预测/种子恢复类）；本例是“种子小范围枚举 + 拷贝构造保留状态”。
- 表达式求值/24 点类逆向：[[ctf-reverse-evil-boost-program-options-spirit-phoenix-calc-24game]]。
- 边界：seed 范围大（>2^16）时需要 mt19937 种子恢复算法而非枚举；`discard` 次数随意但每次固定。

## 检测与防御

- CTF 防守：随机检查用大范围种子/更强的 RNG 与无笔误的严格条件；把关键判断与 md5 分离。
- 现实：RNG 种子可预测是常见缺陷，生产应用应用 CSPRNG。
