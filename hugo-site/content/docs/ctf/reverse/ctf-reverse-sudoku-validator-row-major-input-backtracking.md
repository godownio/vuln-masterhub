---
id: ctf-reverse-sudoku-validator-row-major-input-backtracking
title: 数独校验型 RE：按行优先把 48 位输入填入空格，回溯求解棋盘后按 6 位十进制转 hex 得 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: sudoku-validator-row-major-input-solve
tags:
- ctf
- reverse
- puzzle
- sudoku
- backtracking
- java
- constraint-solving
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1135
  verified_at: '2026-12-13T08:43:03+08:00'
  notes: 已对照原文核对：board常量、48个0、行优先逐位填入、charAt-0要求1-9、每6位十进制toHexString输出变换均与jadx代码一致；回溯求解与拼接输入的思路成立；卡内未写入flag与比赛名
url: /docs/ctf/reverse/ctf-reverse-sudoku-validator-row-major-input-backtracking/
draft: false
kb_aliases:
- 数独逆向
- 数独校验 RE
- 48 位输入填数独
- Java jar 数独题
- 6 位十进制转 hex
- 回溯解数独
---

## 一句话结论

当 RE 题目（常见为 Java jar）把用户输入当作数独空格填充值、校验行/列/3x3 宫合法性，并对输入做格式变换时，解题不必逆加密：先读出初始棋盘与空格（本例 48 个），用回溯解出完整棋盘，按行优先把空格处的数字拼成输入串，再按程序的变换（每 6 位十进制数转十六进制）还原 flag。

## 原理

- **输入即空格填充值**：程序固定一个 9x9 `board`，遍历棋盘遇到 0 就取输入的下一个字符（`charAt(i)-'0'`，要求 1-9），因此输入长度等于 0 的个数（本例 48），输入顺序与 0 在行优先遍历中的出现顺序一一对应。
- **校验是标准数独规则**：对每个格子检查同行、同列、同 3x3 宫内是否存在重复数字；全部通过即视为解谜成功，随后用输入串生成 flag。
- **求解即约束满足**：棋盘已知数足够多时，标准回溯（找空格 → 试 1-9 → 递归 → 撤销）即可在毫秒级解出；若有多解，程序通常只校验合法性而不绑定唯一解，任意合法解可能都能通过，但 flag 变换决定了预期唯一输入，需结合输出格式确认。
- **输出变换要单独还原**：本例 `flag(str)` 每 6 个字符取 `Integer.parseInt`，再用 `Integer.toHexString` 拼接；即 48 位数字 → 8 个 6 位十进制数 → 8 段十六进制拼接成 32 字符。解题时先把输入串正确拼出，再复现该变换（或直接运行程序喂入输入）。
- **为什么先看输出函数**：若只解出数独而不理解 `flag()`，可能得到的是中间数字串而非最终 flag；两者都要复现。

## 触发条件

- 目标是校验型 RE 题（可执行文件或 jar/class），逻辑中存在 9x9 数组与 0 占位。
- 输入长度等于 0 的个数，且被逐位填入空格；校验为行列宫去重。
- 初始棋盘可解（或有唯一解），且程序对输入还有可逆的格式变换。

## 利用步骤

1. 反编译/反汇编定位 `board` 常量、输入读取与填充循环，确认填充顺序（行优先）与合法数字范围。
2. 统计 0 的个数，确认等于要求的输入长度；记录每个 0 的行列坐标顺序。
3. 用回溯写求解器（或现成数独求解代码）解出完整棋盘。
4. 按行优先顺序取出原 0 位置上的数字，拼成 48 位输入串。
5. 复现输出变换：按程序逻辑把输入每 6 位转十六进制并拼接（或直接把输入喂给程序取输出），校验输出格式。
6. 若程序对解的唯一性有额外约束（如校验和、哈希），再据此筛选多个合法解。

## PoC

```python
board = [
    [5,7,0,9,4,0,8,0,0], [0,0,8,0,3,0,0,0,5], [0,1,0,2,0,0,0,3,7],
    [0,0,9,7,2,0,0,0,0], [7,3,4,0,0,8,0,0,0], [0,0,0,0,0,0,7,5,1],
    [3,0,0,0,1,4,2,0,0], [0,6,0,0,0,2,0,4,0], [0,2,7,0,0,9,5,0,0],
]
solved = [row[:] for row in board]

def ok(r, c, n):
    if any(solved[r][i] == n for i in range(9)): return False
    if any(solved[i][c] == n for i in range(9)): return False
    br, bc = r - r % 3, c - c % 3
    return all(solved[br+i][bc+j] != n for i in range(3) for j in range(3))

def solve():
    for r in range(9):
        for c in range(9):
            if solved[r][c] == 0:
                for n in range(1, 10):
                    if ok(r, c, n):
                        solved[r][c] = n
                        if solve(): return True
                        solved[r][c] = 0
                return False
    return True

solve()
digits = ''.join(str(solved[r][c]) for r in range(9) for c in range(9) if board[r][c] == 0)
print('input =', digits, len(digits))
flag_body = ''.join(format(int(digits[i:i+6]), 'x') for i in range(0, len(digits), 6))
print('flag_body =', flag_body)
```

## 变体与关联

- 变体：棋盘换成迷宫、骑士巡游、滑块等约束问题，输入仍是路径/序列；思路同为「读约束 → 求解 → 按序拼接输入」。
- 变体：输入不是数字而是方向字符（WASD、LRUD），校验为可达性/终点条件。
- 变体：输出变换可能为每 6 位十进制转 hex、Base64、异或等，需单独复现。
- 边界：棋盘多解且程序用额外哈希绑定唯一解时，需要把校验逻辑一并建模；校验函数自身有 bug（如跳过自比较的索引条件不严谨）时以实际接受集合为准。

## 检测与防御

- CTF/分析：看到 9x9 常量数组 + 0 占位 + 行列宫去重，即可判定数独类题；先数 0 的个数对齐输入长度。
- 出题侧：若要求唯一解，应保证棋盘唯一或增加校验和；输出变换不要依赖未定义行为（如过大的 parseInt 溢出）。
- 防御（一般软件）：校验型逻辑不应把秘密藏在可求解的公开约束里；用加密/签名而非谜题作为访问控制。
