---
id: ctf-reverse-evil-boost-program-options-spirit-phoenix-calc-24game
title: boost::program_options + spirit::phoenix 表达式求值器逆向：name 既作 24 点算式（5e0*(5-1/5)）又作 XOR 解密 key，利用 || 笔误与 MD5 校验
type: scenario
domain: ctf
path: ctf/reverse
technique: boost-program-options-spirit-phoenix-calc-expression-24game
tags:
- ctf
- reverse
- cpp
- boost
- program-options
- spirit-phoenix
- expression-eval
- 24game
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1288
  verified_at: '2026-12-15T05:27:25+08:00'
  notes: 已对照原文源码核对 program_options 解析、XOR 假 flag、phoenix 表达式求值与字符约束；修正“12 字符”笔误为 11；未本机复现。
url: /docs/ctf/reverse/ctf-reverse-evil-boost-program-options-spirit-phoenix-calc-24game/
draft: false
kb_aliases:
- boost::program_options 逆向
- spirit::phoenix 计算器
- boost phoenix 表达式求值
- 24 点表达式
- 5e0*(5-1/5)
- evil_boost
---

## 一句话结论

C++ boost 题：`boost::program_options` 解析出 `cplusplus/python/javascript`（默认 99/88/77）与 `name`；若 cpp=999、py=777、js=233 时先用 `name[i] ^ (char)(c1+c2*c3)` 与 25 字节密文比对，再进入 `boost::spirit::phoenix` 写的算术表达式文法（+ - * / 括号）对 `name` 求值。约束是字符串长度 11、恰好 5 个数字与 1 个小写字母（且第 2 位是小写字母，只能 `e`）、其余只许 `- * ( ) /`，意图算 24 点 → 解 `5e0*(5-1/5)`（=24）；源码判断里 `||` 误用使条件近乎恒真，最终用给定 MD5 校验答案。

## 原理

- **参数解析**：`opt::options_description` 添加 `cplusplus,cpp=99`、`python,py=88`、`javascript,js=77`、`name`、`help`；`store(parse_command_line(...), vm); notify(vm)`。
- **第一段（假 flag 的 XOR 解密）**：`if (vm.count("name"))` 后 `c1=char(cpp)`、`c2=char(py)`、`c3=char(js)`；仅当 `cpp==999 && py==777 && js==233` 才进 25 字节检查：`(unsigned char)__name[i] ^ (char)(c1+c2*c3) == enc_false_flag[i]`，不等 `_exit(i)`；随后打印 `flag{name}`（假 flag，`//flag{This is the wrong flag...}`）。
- **第二段（phoenix 计算器）**：`struct calc_closure : closure<calc_closure,double> { member1 val; }`；规则
  `factor = real_p[val=arg1] | ('(' >> exp[val=arg1] >> ')')`
  `term = factor[val=arg1] >> *(('*' >> factor[val*=arg1]) | ('/' >> factor[val/=arg1]))`
  `exp = term[val=arg1] >> *(('+' >> term[val+=arg1]) | ('-' >> term[val-=arg1]))`
  以 `parse(szExp, exp[assign_a(result)], space_p)` 求 `double result`。
- **约束检查**：
  - `strlen(szExp) == 11`；
  - 逐字符计数：`'0'..'9'` → count_num；`'a'..'z'` → count_alpha；大写字母 → `Sleep(100000000)`（挂死）；其余只允许 `- * ( ) /`，否则 `_exit(-1)`；
  - `count_num == 5 && count_alpha == 1`；`szExp[1]` 必须是小写字母（否则 Sleep+failed）；
  - 通过后 `if (result - 24 < 0.0000001 || result - 24 > 0.0000001) { ... MD5 is 293316bfd246fa84e566d7999df88e79 ... flag{name} }`——`||` 应为 `&&` 的笔误使条件几乎恒成立，所以给 MD5 让人校验正确解。
- **破解**：11 字符里 5 数字 + 1 个小写 `e` + 运算符（`- * ( ) /`），即 24 点；`5e0*(5-1/5) = 5*4.8 = 24`（长度 11、e 在第 2 位、5 个数字），与给定 MD5 对上 → name 就是答案（flag）。

## 触发条件

- 64/32 位 Windows PE，能命令行传 `--name=...`（program_options 语法 `--cplusplus=999 --python=777 --javascript=233 --name=...`）。
- 需先过 cpp/py/js 三数相等判断才会走到表达式检查（否则直接打印假 flag）。
- 表达式语义是浮点双精度，参与 `- * ( ) /` 与科学计数法 `e`。

## 利用步骤

1. 逆向/字符串识别 `All options`、`your C++ grades` 等 → program_options 选项。
2. 找到 999/777/233 与 XOR 解密段（print 假 flag 的路径）。
3. 识别 phoenix 文法规则与字符/计数约束。
4. 凑 24 点：`5e0*(5-1/5)`，核对长度 11、5 数字、e 在第 2 位。
5. 用题目给的 MD5 `293316bfd246fa84e566d7999df88e79` 校验；提交 `--name=5e0*(5-1/5)`（且 cpp=999 py=777 js=233）拿真 flag。

## PoC

```text
--cplusplus=999 --python=777 --javascript=233 --name=5e0*(5-1/5)
```

## 变体与关联

- 同为 boost 逆向：[[ctf-reverse-cplusplus-boost-spirit-mt19937-seed-bruteforce]]（spirit 解析 + mt19937 种子枚举）。
- 表达式求值器类逆向：见表达式/公式解释器类卡；本卡的关键是 `e` 科学计数法与 24 点约束。
- 边界：phoenix 文法可能被编译器内联成难以阅读的模板代码；抓住 `real_p`/`space_p` 与 parse 入口即可。

## 检测与防御

- CTF 防守：把判定写正确（`&&`/`||` 不要写反），条件不与 MD5 泄露并存；约束更严格避免多解。
- 现实：命令行选项解析错误处理；溢出/除零防护。
