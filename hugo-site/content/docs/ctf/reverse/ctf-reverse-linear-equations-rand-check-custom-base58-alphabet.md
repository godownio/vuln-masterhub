---
id: ctf-reverse-linear-equations-rand-check-custom-base58-alphabet
title: RE 逆向两段校验：checktime 用 8 个 rand() 值乘固定系数等于常数的线性方程组解出 flag 前 8 位；check 变体 Base58 改密码表解码得后半段
type: scenario
domain: ctf
path: ctf/reverse
technique: reverse-linear-equations-rand-check-custom-base58
tags:
- ctf
- reverse
- linear-equations
- base58
- custom-alphabet
- rand
- cpp
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T11:00:37+08:00'
  notes: 已对照原文核对；checktime 8 条乘加等式系数与常数、flag{Th3、/58 %58 循环、自定义字母表 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxy、串 fQcoNZxMvNxAVW7UJh5vQNyyuaphLAGo8g 解码 sEcondBe5tTime1s_n0w} 均与原文一致；dedup 20 候选全部 new；非组件类无版本字段。
url: /docs/ctf/reverse/ctf-reverse-linear-equations-rand-check-custom-base58-alphabet/
draft: false
kb_aliases:
- Secret RE
- checktime 线性方程
- 改表 base58 解码
- base58 自定义密码表
- rand 线性组合校验
- 8 元一次方程组逆
---

## 一句话结论

RE 题的 main 有两段校验：`checktime()` 里把 8 个 `rand()` 值 `*(&v5+i)=rand()` 用 8 条固定的线性组合（`Σ c_i·v_i == 常数`，8×8）约束，已知 `flag{` 前缀即可解方程（或枚举后 3 位）还原前 8 个字符 `flag{Th3`；`check()` 是把大整数数组按 58 取余、用改过的 password 表 `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxy` 输出——即自定义字母表的 Base58，拿 base58 解码脚本换表即可解出后半段 `sEcondBe5tTime1s_n0w}`。

## 原理

- **checktime 方程组**：反汇编见 `*(&v5 + i) = rand();` 后紧跟 8 个 `&&` 条件，每个是 `Σ (常数_k × v_k) == 常数`（如 `14766*v11+18242*v10+...+12289*v12 == 12977737`），8 个方程 8 个未知数（v5..v12，对应 flag 前 8 字符的值）。已知前 5 位是 `flag{` 可解出其余 / 或直接对后 3 位暴力；解出得 `flag{Th3`。
- **check 的变体 Base58**：`while(1){ for(j=0; !v12[j]; ++j); if(j>=v11) break; v9=0; while(j<v11){ v1=(v9<<8)+v12[j]; v12[j]=v1/58; v9=v1%58; ++j;} s[v5++]=v9; }` 是典型大整数按 58 进制除余（最高位取余），输出经 table `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxy` 映射字符——Base58 编码的标准循环，只是字母表被换成自定义的（少 0OIl、末尾 y 而非 z 等变体）。
- 因此解 `check`：取标准的 base58 解码（BC 版）实现，把 `$alphabet` 换成题目的 table，对输出的字符串 `fQcoNZxMvNxAVW7UJh5vQNyyuaphLAGo8g` 解码 → `sEcondBe5tTime1s_n0w}`。
- 拼起来 `flag{Th3` + `sEcondBe5tTime1s_n0w}` = 完整 flag。原文另注：只跑程序给后半段也能过，说明 checktime 其实是可绕的弱校验。

## 触发条件

- 逆向题有多个 check 函数/校验段，其中一段是常量系数线性方程（rand 值/输入字符），另一段是自定义字母表的进制编码。
- 有已知 flag 前缀或可暴力的小空间。

## 利用步骤

1. 逆 main，定位 checktime（8 条线性方程）与 check（÷58 循环 + 字母表）。
2. 解 checktime：按 `flag{` 前 5 个已知字符代入，解 8×8 线性方程组（或枚举后 3 个字符）→ `flag{Th3`。
3. 识别 check 为 Base58：抓其输出串（如 `fQcoNZxMvNxAVW7UJh5vQNyyuaphLAGo8g`），取 base58 解码脚本把字母表换成 `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxy`。
4. 解码得 `sEcondBe5tTime1s_n0w}`，拼接得 flag。

## PoC

```php
<?php
$encode = "fQcoNZxMvNxAVW7UJh5vQNyyuaphLAGo8g";
echo base58_decode($encode);   // 把下方函数的 $alphabet 换成题目的自定义表
function base58_decode($base58) {
    $alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxy';
    $base = strlen($alphabet);
    $indexes = array_flip(str_split($alphabet));
    $chars = str_split($base58);
    $decimal = $indexes[$chars[0]];
    for ($i = 1, $l = count($chars); $i < $l; ++$i) {
        $decimal = bcadd(bcmul($decimal, $base), $indexes[$chars[$i]]);
    }
    $output = '';
    while ($decimal > 0) {
        $output = pack('C', bcmod($decimal, 256)) . $output;
        $decimal = bcdiv($decimal, 256, 0);
    }
    return $output;
}
// -> sEcondBe5tTime1s_n0w}   （接上 checktime 解出的 flag{Th3）
```

## 变体与关联

- 变体：线性方程组的未知量是输入字符的 ASCII；系数矩阵可逆直接解，未知字符少时暴力；字母表可能是标准比特币表/Flickr 表的变体，注意从代码抄全。
- 关联：[[ctf-crypto-base58-wrailfence-rot13]]（Base58 多层编码）、[[ctf-crypto-custom-base64-charset-oracle-recovery]]（改表 base 族）、[[ctf-crypto-base32-custom-alphabet-cyberchef-decode]]。
- 边界：checktime 常被编译器随机化顺序/分段，价入前先照抄系数；base58 需按编码方向（大端高位）对齐。

## 检测与防御

- （CTF 型）看到「一长串 && 乘加等式」→ 线性方程组；看到「/58、%58 + 字母表」→ 改表 Base58。
- 防御视角：校验逻辑混淆/多点绑定；别让任何一段可被独立绕过。
