---
id: ctf-reverse-patch-cmp-gdb-breakpoint-dump-matrix-expected-password
title: RE 逆向：把 func2 里查 matrix 表的 != 判断 patch 成 == 并用 gdb 在 cmp al 处下断点，从寄存器逐字节 dump 期望的 password
type: scenario
domain: ctf
path: ctf/reverse
technique: patch-ne-to-eq-gdb-breakpoint-dump-matrix-expected-password
tags:
- ctf
- reverse
- patching
- gdb
- breakpoint
- pie
- compare
- matrix
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1346
  verified_at: '2026-12-17T04:54:03+08:00'
  notes: 已对照原文与图片核对：图12 func2 两处 != 比较（matrix[100*a+b] 与 v4*v4%97/v5*v5%97 下标）与 patch != 为 == 思路、图11 strcat(input,模数串)+0x3038、cmp cl,al 断点读 RAX 期望字符、28 字节 password 均与原文一致。已按规则清理正文中带赛事缩写的 flag 前缀写法（改为中性 flag 格式表述，知识库卡片与 staging 草稿同步），password 内容保留。未设 affected_versions；未执行 PoC。
url: /docs/ctf/reverse/ctf-reverse-patch-cmp-gdb-breakpoint-dump-matrix-expected-password/
draft: false
kb_aliases:
- patch != 为 == 断点读期望字符
- gdb 断点 dump cmp al
- 查表校验 patch 读矩阵值
- PIE 下 patch 程序看比较值
- 逐字符比较断点收集 password
---

## 一句话结论

当程序对 password 做逐字符查表比较、不相等就 `fail()` 时，即使开了 PIE 无法直接静态硬改，也可以把两处 `!=` 条件 patch 成 `==`（让任意输入都能通过），再在比较指令（`cmp cl, al`）下 gdb 断点：每次命中时 `al`/`rax` 保存的是从 `matrix` 表中取出的"期望字符"，把任意输入（如一串 `!`）逐字符跑完、收集断点处的寄存器值，即得到完整 password（28 字节，原文收集为 `R3v3rS1Ng_#s_h311_L0t_Of_Fun`，程序再把 password 嵌入 flag 格式输出）。

## 原理

- **第二阶段的校验结构**：`func2(&password, input, "27644437104591489104652716127")`。它先 `strcat(input, 模数串)` 把第一阶段的输入与 `"27644437104591489104652716127"` 拼起来，再在串尾写入 `0x3038`（小端两字节 0x38、0x30，即 ASCII `80`）与 `\0`。随后两个 while 循环把拼接串按每 2 位数字（`10*(c-48)+(c+1-48)`）成对取值，用 `matrix[100*a + b]`（第二个循环用 `v4*v4%97`、`v5*v5%97` 做下标）查表，与 `password[v7]` 逐字节比较：`if (*((_BYTE *)password + v7) != matrix[...]) fail(1LL);`。
- **为何 patch**：程序开了 PIE，作者不熟 angr 在这类大矩阵查表上的用法；把两行 `!=` 改成 `==` 后，`fail(1LL)` 不会被调用（或逻辑被反转使循环得以继续），程序跑完循环并以 flag 格式打印 password（`printf("<前缀>{%s}\n", password)`）。
- **断点读期望值**：比较指令 `cmp cl, al` 的两个操作数分别是输入的 `password[v7]` 与查表得到的期望字节；在 `cmp` 处下断点，每次命中读 `RAX`（`al`）即读出当前期望字符；输入随便填（原文 `!!!!!!!!!!!!!!`），按断点命中顺序收集即得完整 password。
- **为什么值得收录**：这是"patch 比较分支 + 断点读比较寄存器"的通用做法：不需要逆清 matrix 的生成逻辑，也不用解第二阶段，直接让程序自己把期望值算出来供你抄。

## 触发条件

- 目标程序可本地运行、可用 gdb 调试，可 patch 二进制（PIE 不影响 patch 后重新映射，只要 patch 文件字节或在运行前改内存）。
- 校验是逐字节比较（循环里与表/常量比），失败路径可被短路。
- 比较指令处能得到期望值（某一操作数为查表/常量结果，另一操作数为用户输入）。

## 利用步骤

1. IDA 定位第二阶段函数 `func2`，找到两处 `if (password[v7] != matrix[...]) fail(1LL);`。
2. 把两处 `!=` 条件 patch 成 `==`（IDA patch 或十六进制改条件跳转）。
3. gdb 加载程序，在 `cmp cl, al`（或对应比较指令）处下断点`b *func2+...`。
4. 运行，输入 key（第一阶段用 CRT 解出的 25 位数字，见关联卡）和任意 password（原文随便输入一串 `!`）。
5. 每次断点命中读一次寄存器值（`al`/`rax`），记录下期望字节；循环结束（拼接串 25+29+2=56 字节 → `strlen>>1`=28 次）后得到完整 28 字节 password。
6. 用收集到的 password 跑原程序（不 patch）验证，程序输出 flag。

## PoC

```text
# 1) IDA 把两处 != 改为 == 保存；gdb 在比较指令下断点
b *func2+cmp_offset
run
# 2) 输入任意 password（例如一串 !），每次断点命中读取:
p/x $rax        # 或 $al，即 matrix 查表得到的期望字符
# 3) 按命中顺序收集字节 → 完整 password
```

原文收集到的 password（28 字节，程序以 flag 格式打印）：

```text
R3v3rS1Ng_#s_h311_L0t_Of_Fun
```

## 变体与关联

- 关联：[[ctf-reverse-multi-modulus-linear-congruence-crt-getnum-bigmod]]（同题第一阶段：CRT 求 25 位 key；该 key 与模数串拼接后进入本函数的 matrix 查表）、[[ctf-reverse-always-true-cmp-patch-win-branch]]（cmp 立即数 patch 进 win 分支）、[[ctf-reverse-gdb-blackbox-bytewise-plaintext-brute]]（gdb 断点逐字节黑盒还原的另一形态）。
- 变体：把 `!=` 改成 `==` 后 fail 被跳过/或反之让循环不退出；断点也可下在 `fail` 调用前读期望值；或直接 dump matrix 后用脚本按索引公式算 password。
- 边界：若比较不逐字节（先摘要再比）或期望值不在寄存器中出现（如 memcmp），需换思路（hook memcmp 看参数）。

## 检测与防御

- 本题为逆向技巧（非真实漏洞）；写题时若想防这类"断点读期望值"，可把期望字符在内存中变换存储、用 memcmp/哈希整体比较，或用反调试检测。
- 分析侧：patch 前备份；PIE 下 patch 文件后直接运行即可，无需关心基址。
