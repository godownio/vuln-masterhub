---
id: ctf-reverse-multi-modulus-linear-congruence-crt-getnum-bigmod
title: RE 逆向：getNum 从数字串 "27644437104591489104652716127" 按偏移切出 5 个模数，mod 按位求 input % m_i == r_i，中国剩余定理（CRT）解出 25 位 Key
type: scenario
domain: ctf
path: ctf/reverse
technique: multi-modulus-linear-congruence-crt-recover-bignum-input
tags:
- ctf
- reverse
- crt
- linear-congruence
- big-number-mod
- gdb
- getnum
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1346
  verified_at: '2026-12-17T04:53:58+08:00'
  notes: 已对照原文与图片核对：图05 主逻辑 getNum 五次切模数、strlen(input)>30 fail、mod(input,v3)!=v12 等五连判与余数 213/229/25/83/135 一致；图06 getNum、图07 mod 逐位取模源码与卡片一致；图08 gdb main+277 查看 getNum 返回值与栈上模数串 27644437104591489104652716127；图09 CRT 脚本输出 3087629750608333480917556（25 位，≤30）。未设 affected_versions；未执行 PoC。
url: /docs/ctf/reverse/ctf-reverse-multi-modulus-linear-congruence-crt-getnum-bigmod/
draft: false
kb_aliases:
- 中国剩余定理逆向题
- 5 个线性同余方程
- input % m == r 校验
- getNum 切数字串模数
- big number mod 逐位取模
- CRT 求大整数 key
---

## 一句话结论

程序把模数字符串 `"27644437104591489104652716127"` 传给 `getNum(str, offset, len)` 按偏移切出 5 个模数（27644437、10459、1489、1046527、16127），用 `mod(input, m)` 对输入的十进制字符串逐位取模（`v3 = (10*v3 + digit) % m`），校验 `input % m_i == r_i` 且 `strlen(input) <= 30`。5 组同余式（余数 213、229、25、83、135）用中国剩余定理直接解出 25 位大整数 `3087629750608333480917556` 作为 Key；模数与余数可通过 gdb 断点看 `getNum` 返回值/比较值拿到。

## 原理

- **getNum 切模数**：`__int64 getNum(__int64 *str, int a2, int a3)` 的循环 `for (i = a2; i < a2 + a3; ++i) v4 = 10 * v4 + *((char*)str + i) - 48;`——把字符串从下标 `a2` 起取 `a3` 个字符按十进制转整数。主逻辑用固定偏移依次取出 5 个模数：`getNum("27644437104591489104652716127", 0, 8)` → 27644437，之后偏移累加取 10459（5 位）、1489（4 位）、1046527（7 位）、16127（5 位）——那串数字就是 5 个模数的拼接。
- **mod 逐位取模**：`__int64 mod(const char *input, int a2)` 循环 `v3 = (signed int)(10 * v3 + input[i] - 48) % a2;`——按十进制逐位处理输入字符串，等价于把任意长度十进制数对 `a2` 取模，支持 30 位以上的大数。
- **5 个线性同余式**：主逻辑做 5 次 `if ((unsigned int)mod(input, getNum(...)) != vXX) fail();`，对应的约束（原文从 gdb/常量读出）为：
  `input % 27644437 == 213`、`input % 10459 == 229`、`input % 1489 == 25`、`input % 1046527 == 83`、`input % 16127 == 135`。
- **CRT 求解**：5 个模数两两互素，乘积远大于解的取值范围；由中国剩余定理在模 `Πm_i` 下唯一解出 `x = Σ (M_i * inv(M_i mod m_i, m_i) * r_i) mod Πm_i` → 3087629750608333480917556（25 位，满足 `strlen(input) <= 30`）。
- **取数技巧**：`getNum` 的返回值不受输入影响，原文在 gdb 里对 `getNum` 调用处下断点动态读出（图落点 main+277 处 `rax`），再比对 `mod` 结果；也可以直接静态读字符串切分。

## 触发条件

- 程序存在"输入十进制大数对若干常数取模等于固定余数"的校验。
- 模数/余数可静态读出或动态调出（可在 `getNum`/比较点下断点）。
- 模数两两互素（乘积小于输入长度上限对应的数值范围），存在唯一解。

## 利用步骤

1. 反编译主逻辑：`scanf("%s", input)`，`strlen(input) > 30` 则 fail。
2. `getNum((__int64*)"27644437104591489104652716127", offset, len)` 依次取出 5 个模数（偏移按 `len` 累加）；或 gdb 在 getNum 调用后下断点看返回值（原文：第一个值是 27644437）。
3. 读出 5 组 `(m_i, r_i)`：`(27644437, 213)`、`(10459, 229)`、`(1489, 25)`、`(1046527, 83)`、`(16127, 135)`。
4. 用中国剩余定理脚本求解（原文 Python 脚本见 PoC），得到 x。
5. 校验位数 ≤ 30 后把 x 作为 Key 输入，进入 `func2` 第二阶段（`input` 会与模数串拼接后用于查表校验，见关联卡）。

## PoC

```python
from functools import reduce

def egcd(a, b):
    if 0 == b:
        return 1, 0, a
    x, y, q = egcd(b, a % b)
    x, y = y, (x - a // b * y)
    return x, y, q

def Chinese_remainder(pairs):
    mod_list, remainder_list = [p[0] for p in pairs], [p[1] for p in pairs]
    mod_product = reduce(lambda x, y: x * y, mod_list)
    mi_list = [mod_product // x for x in mod_list]
    mi_inverse = [egcd(mi_list[i], mod_list[i])[0] for i in range(len(mi_list))]
    x = 0
    for i in range(len(remainder_list)):
        x += mi_list[i] * mi_inverse[i] * remainder_list[i]
        x %= mod_product
    return x

pairs = [(27644437, 213), (10459, 229), (1489, 25), (1046527, 83), (16127, 135)]
print(Chinese_remainder(pairs))   # 3087629750608333480917556
```

关键函数（原文反编译）：

```c
__int64 getNum(__int64 *str, int a2, int a3) {
  unsigned int v4 = 0;
  for (int i = a2; i < a2 + a3; ++i)
    v4 = 10 * v4 + *((char *)str + i) - 48;
  return v4;
}
__int64 mod(const char *input, int a2) {
  unsigned int v3 = 0;
  for (int i = 0; i < strlen(input); ++i)
    v3 = (signed int)(10 * v3 + input[i] - 48) % a2;
  return v3;
}
```

## 变体与关联

- 关联：[[ctf-reverse-patch-cmp-gdb-breakpoint-dump-matrix-expected-password]]（同一程序的第二阶段：拼接模数串后查 matrix 的 password 校验）、[[ctf-reverse-linear-equations-rand-check-custom-base58-alphabet]]（rand 线性方程组类校验）。
- 变体：模数不互素/余数冲突时需用扩展 CRT 或先合并同余式；余数由动态常数决定（需调试读数）；`mod` 也可被写成逐位累乘 10 再取模的等价形式。
- 边界：模数有公因子或解超过长度限制时需找最小解或另寻约束。

## 检测与防御

- 本题为逆向技巧（非真实漏洞）；实际实现中避免用"多个小模数取余"作为认证校验（可用 CRT 直接还原）。
- 若必须用大数校验，应使用哈希/HMAC 等不可逆方式而非同余方程组。
