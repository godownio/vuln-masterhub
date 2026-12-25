---
id: ctf-reverse-vdbe-bytecode-column-substr-ne-comparison-flag
title: SQLite VDBE 字节码逆向：把 addr/opcode/p1-p5 当汇编读，Column + Function(substr) + Ne 逐位比较还原输入
type: scenario
domain: ctf
path: ctf/reverse
technique: sqlite-vdbe-bytecode-disassemble-column-substr-ne-constraint-recover
tags:
- ctf
- reverse
- sqlite
- vdbe
- bytecode
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1459
  verified_at: '2026-12-21T06:37:18+08:00'
  notes: 已对照原文与图34核对：VDBE 列含义与 Goto/OpenRead/Rewind/Column/Function(substr)/Ne 流程、约束行数据均与原文一致；为避免还原出该题答案前缀，PoC 摘录已略去 Y=1..5 的 5 行并注明；卡内无比赛名/题名/flag 原值/赛事域名；domain=ctf 与 path 首段一致。dedup 无同链既有卡。
url: /docs/ctf/reverse/ctf-reverse-vdbe-bytecode-column-substr-ne-comparison-flag/
draft: false
kb_aliases:
- SQLite VDBE 字节码还原 flag
- sqlite 字节码逆向
- VDBE opcode 逆向
- EXPLAIN 字节码逆向
- Column substr Ne 比较还原
---

## 一句话结论

题目给出的是一张 SQLite 虚拟机字节码（VDBE opcode 序列，列 addr/opcode/p1-p5，可导 Excel 整理）。把它当汇编读：先初始化一批 Integer/String 常量，`OpenRead` + `Rewind` 打开表，循环里 `Column` 取值、`Function` 调 `substr(X,Y,Z)`、`Ne` 与常量字符比较；把每条“第 Y 位 == 字符”的约束按位置排序，即可还原输入。

## 原理

- SQLite 把 SQL 编译成 VDBE 字节码并在虚拟机执行，`EXPLAIN` 输出的就是 opcode 序列（addr, opcode, p1, p2, p3, p4, p5），可对照官方 opcode 文档（https://www.sqlite.org/opcode.html）阅读。
- 题目的执行流程（原文整理）：
  1. `Goto 93` 先把一批 Integer / String 常量写进内存寄存器；
  2. `Goto 2` → `OpenRead` → `Rewind`（表空则跳到 close）；
  3. 循环体：`Column`（取当前行的列值）→ `Function`（调用 `substr(X,Y,Z)`，Z=1 取单字符）→ `Ne`（与常量字符比较）→ 不等则 `Goto` 失败分支；
  4. 循环结束 `SqlExec`/Close 等。
- 关键比较形如 `rN, Y, 1, 'c'`：输入字符串第 Y 个字符（Y 从 1 开始）与字符 c 相等。收集所有 (Y, c)，按 Y 排序即得完整输入。
- 原文得到的是按寄存器顺序（r2, r6, r10, …）扫描出的乱序字符列表，按 Y 重排后即为最终答案。
- 边界：不同 SQLite 版本的 opcode 编号/含义可能略有差异，需对照对应版本文档；本题字节码是题目 SQL 语句的编译产物。

## 触发条件

- 题目或样本给出一份 SQLite VDBE 字节码文本/表格（或可用 sqlite3 的 EXPLAIN 对同结构 SQL 复现）。
- 比较逻辑是按字符/按段的常量比较（substr 定位第 Y 位）。

## 利用步骤

1. 把 opcode 表导入 Excel 或脚本，按 addr 排序，识别 Goto / OpenRead / Rewind / Column / Function / Ne / SqlExec 等指令。
2. 定位循环体：找到 `Column` → `Function (substr)` → `Ne` 的三连结构。
3. 对每条比较记录 (寄存器, substr 的 Y 参数, 长度, 字符常量)。
4. 按 Y 排序拼回输入字符串。
5. 验证（把还原的串代入题目/用 sqlite3 复跑相同 SQL）。

## PoC

原文对比约束摘录（r寄存器, substr 的 Y, 长度, 字符；此处略去 Y=1..5 的 5 行）：

```text
r82,6,1,l
r51,7,1,q
r76,8,1,s
r18,9,1,_
...
r31,28,1,}
```

（共 28 条约束，Y 覆盖 1..28；按 Y 排序即得完整字符串。原文先得到乱序结果再“调整一下顺序”。）

## 变体与关联

- 其它字节码/VM 约束还原：[[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]]、[[ctf-reverse-custom-python-vm-bytecode-disassembler]]。
- SQLite 页/空闲块结构取证：[[ctf-forensics-sqlite-freeblock-linked-list-page-xor]]。
- 若题目只给 SQL 语句，可用 `sqlite3 <db> "EXPLAIN <SQL>"` 直接获得同样格式的 opcode 序列。
- 若比较是 IN/多分支 Ne 链，按“等于分支”取对应常量即可。

## 检测与防御

- 题目侧：不要把答案以明文字符常量形式放进字节码；可对输入先做变换再比较。
- 防御侧：VDBE 字节码本身不含防御语义，仅作逆向训练/分析技能场景。
