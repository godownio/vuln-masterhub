---
id: crypto-lattice-lwe-error-embedding-lll-recover-secret
title: LWE 误差问题：把 A·x+e=b 增广成嵌入格，LLL 找短向量恢复小秘密 x
type: scenario
domain: ctf
path: ctf/crypto
technique: lwe-error-embedding-lattice-lll-recover-secret
tags:
- crypto
- lattice
- lwe
- lll
- cvp
- embedding
- sage
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1162
  verified_at: '2026-12-13T14:03:42+08:00'
  notes: 已对照原文全文核对：A·x+e=b 增广 (-b,1) 嵌入格、LLL 取短向量、solve_left 恢复 x 与原文 exp 一致；缩放倍数与 Sage ^ 语义说明准确；与既有 Kannan embedding 卡输入形态与构造不同。原文无图片；未复跑。
url: /docs/ctf/crypto/crypto-lattice-lwe-error-embedding-lll-recover-secret/
draft: false
kb_aliases:
- LWE 误差学习
- 嵌入格 attack
- CVP 最近向量问题
- A·x+e=b 格规约
- LLL 恢复明文向量
- 格上误差问题
---

## 一句话结论

当拿到 `A·x + e = b` 且误差 `e` 相对 `b` 很小、`x` 各分量也较小时，可以把目标行 `(-b, 1)` 拼到 `A` 的行下面构造一个增广格（嵌入格），使格中存在由 `(x·A - b, 1) = (e, 1)` 组合出的短向量；对格做 LLL 规约即可取出该短向量，再用 `solve_left` 解出 `x`，无需直接求逆。

## 原理

- **问题本质**：`A` 为已知 n×n 矩阵，`b` 为已知向量，真实关系是 `A·x + e = b`。若 `e = 0`，直接 `x = A⁻¹b` 即可；误差存在时直接求解会得到被噪声污染的结果。
- **为什么能转成格问题**：把 `A` 的每一行（追加一个 0 分量）作为格基向量，再把目标行 `(-b, 1)`（末尾补 1 用于标记组合系数）放进同一组基，则取组合系数为 `(x₁, …, xₙ, 1)` 时得到 `(x·A - b, 1) = (e, 1)`。由于 `e` 的小分量和末尾的 1，这个向量在格中明显短于随机组合，LLL 规约后往往出现在最短向量里。
- **为什么需要缩放成整数**：题目给的 `A`/`b` 常是浮点数（例如把浮点结果存成十进制文本读回，本身就引入了舍入误差），而格规约要求整数格。做法是整体乘一个足够大的倍数 `M`（如 `10^20`）后取整：`A' = int(A·M)`、`b' = int(-b·M)`，误差项也被同步放大约 `M` 倍，短向量判断不受影响。代码在 Sage 中运行，`^` 即幂运算（Python 原生 `^` 是异或，移植时须写成 `**`）。
- **解出 x**：`ans = M.LLL()[0]` 是规约后的短向量（近似 `(x·A' - b', 1)` 或其倍数），用 `M.solve_left(ans)` 求组合系数，其前 n 个分量即 `x`（例如 ASCII 码表示的 flag），最后一个分量为 1（或比例因子）。`M.solve_left` 对超定/含噪声的 `M·? = ans` 给出精确的整数分解，因为 `ans` 本来就是由 `M` 的行组合出来的。
- **CVP 视角**：等价于在 `A` 的列向量生成的格中找距离 `b` 最近的向量（最近向量问题/`CVP`），嵌入格是把它化成最短向量问题（`SVP`）的常用手法；误差越小、维数越低，LLL 越容易命中。

## 触发条件

- 已知完整的 `A` 与 `b`，且真实关系为 `A·x + e = b`，其中噪声 `e` 各分量远小于 `b` 的分量量级（如舍入误差）。
- 秘密向量 `x` 各分量也不大（如按字符取值），保证 `(e, 1)` 在格中足够短、LLL 能把它排到最前。
- 浮点数据可整体缩放为整数，且缩放倍数不破坏短向量性质。

## 利用步骤

1. 读出 `A`、`b`（浮点文本逐行解析），选定缩放倍数 `M`（如 Sage 中 `10^20`）。
2. 构造整数矩阵：`A' = [[int(a·M)]…]`，`b' = [int(-bᵢ·M)]`。
3. 增广成 `(n+1)×(n+1)`：前 n 行是 `A'` 的每行末尾补 0；最后一行 `(b', 1)`。
4. 对增广格做 `LLL()`，取第一个短向量 `ans`。
5. `x = M.solve_left(ans)`，取前 n 个分量转字节/字符串即恢复明文。

## PoC

```python
# Sage
A = gravity(n)                      # 已知 n×n 矩阵（题目给定/按题面公式重建）
multiple = 10 ^ 20                  # Sage 中为 10^20；Python 需写 10**20
A = [[int(j * multiple) for j in row] for row in A]
b = [int(i * (-1) * multiple) for i in b]   # 目标向量取负并缩放

M = [A[i] + [0] for i in range(n)]
M.append(b + [1])
M = Matrix(ZZ, n + 1, n + 1, M)

ans = M.LLL()[0]                    # 短向量 ≈ (e·M, 1)
flag = M.solve_left(ans)            # 组合系数 = (x, 1)
print(bytes(flag[:-1]).decode())
```

说明：原文的示例中 `A` 由题面公式（`d/n·(d²+((i-j)/n)²)^(-1.5)` 形式的带状矩阵）重建，`b` 是 `A·x` 以浮点文本保存后读回的值，读回误差即短向量中的 `e`；`n=85`、`multiple=10^20` 时一次 LLL 即恢复。该 exp 依赖 Sage 的 `Matrix/LLL/solve_left`，照抄到原生 Python 会因 `^` 语义与缺少格函数而失败。

## 变体与关联

- **无嵌入的直接 CVP**：也可用 Babai 最近平面法或对 `A` 的格基做 BKZ 后求最近向量，效果取决于维数与噪声；嵌入格写法最省事。
- **同篇 AGCD 变体**：另一种“误差导致线性关系失效”的问题（`xᵢ = p·qᵢ + eᵢ`）用不同的方阵构造恢复公因子，见既有卡 [[ctf-crypto-agcd-sda-lattice-small-error-recovery]]。
- **关联问题族**：隐藏数问题（HNP）、截断线性同余、带误差的线性方程组都可归约成“格中找短向量”，构造思路一致，仅基矩阵摆法不同。
- 边界：噪声量级接近 `b` 或维数过高（LLL 复杂度与近似因子限制）时短向量不再唯一，需要 BKZ 更强规约或更多样本。

## 检测与防御

- 本题型属于密码分析场景，防守侧对应的是参数选择：LWE 类方案必须使用足够大的噪声分布与安全参数集（标准参数下嵌入格攻击不可行），不要把“舍入误差可忽略”的线性关系直接当加密。
- 出题/审计提示：若题目把浮点结果以十进制文本输出，读回误差会被攻击者利用；改用大素数模运算而非浮点可避免该攻击面。
