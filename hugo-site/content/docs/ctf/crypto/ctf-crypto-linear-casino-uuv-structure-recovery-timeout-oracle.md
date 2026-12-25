---
id: ctf-crypto-linear-casino-uuv-structure-recovery-timeout-oracle
title: LinearCasino：pqsigRM (U|U+V) 结构恢复启发式 + 超时侧信道区分随机/结构化矩阵猜决策位
type: scenario
domain: ctf
path: ctf/crypto
technique: uuv-code-structure-recovery-timeout-decision-oracle
tags:
- ctf
- crypto
- linear-algebra
- gf2
- code-based
- uuv
- structure-recovery
- timeout-oracle
- sage
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1071
  verified_at: '2026-12-11T18:00:52+08:00'
  notes: 已通读全文并核对3张图片（图01赛题页 PWND/434分、图02 pqsigRM README 的 U|U+V structure recovery、图03 exp 日志输出 flag flag{...}），与卡片一致。已修正三处表述：(1)A为随机矩阵而非保证可逆，改为随机矩阵左乘/行变换；(2)find_swaps 并非3轮收敛，按原文实测改为结构矩阵循环体正常完成但 rank 恒 >dimA、计数≥3提前返回，随机矩阵卡在 solve_left；(3)为什么成立改为按实测执行行为差异表述。已与同挑战 Gram 矩阵区分卡 ctf-crypto-uuv-code-distinguisher-gram-matrix-rank 互链（经特殊指示：同一挑战两条独立手法，保留并列）。未设 affected_versions（CTF 题）、无来源泄漏字段。
url: /docs/ctf/crypto/ctf-crypto-linear-casino-uuv-structure-recovery-timeout-oracle/
draft: false
kb_aliases:
- LinearCasino
- Are you Super Guesser
- (U|U+V) 结构恢复
- pqsigRM find_U_UV
- hull 列配对
- 矩阵结构区分器
---

## 一句话结论

 LinearCasino 每轮给出一个 110×200 的 GF(2) 矩阵（经随机矩阵左乘与随机列置换混淆），要求猜出它来自随机矩阵还是 `[[D1,D1],[0,D2]]` 的 (U|U+V) 块结构矩阵；用 pqsigRM 的 `find_U_UV` 结构恢复启发式处理：真结构矩阵先由 hull（C ∩ C⊥）的重复列恢复列配对，再让 find_swaps 的循环体顺利跑完（原文实测其 rank 始终 > dimA，改编为迭代 3 轮即返回 1）；随机矩阵则卡死在 solve_left 求解上。把恢复过程包 1 秒超时，按时完成猜 1、超时猜 0，即可 100 轮全中拿 flag。

## 原理

- **题目侧矩阵**：`ct = A * B[decision] * C`，其中 A 为随机 110×110 矩阵（行混淆，可逆时即行空间换基）、C 为 200×200 随机置换矩阵；`B[1] = [[D1,D1],[0,D2]]`（D1 60×100、D2 50×100 随机），`B[0]` 为普通随机 110×200 矩阵。左乘 A 是行变换、右乘 C 是列置换，（U|U+V）结构在变换后仍可被结构恢复算法识别，但直接看不出来。
- **(U|U+V) 结构特征**：`[x | x]` 型行（U 部分）与 `[0 | y]` 型行（V 部分）构成 `(U|U+V)` 码。该结构使 `C ∩ C⊥`（hull）非平凡，且 hull 中会成对出现相同列：置换过的配对列在 hull 矩阵里列向量完全相同。
- **列配对恢复**：由 `Hdual = right_kernel(Hpub)`、`FF = stack(Hdual, Hpub)`、`hull = right_kernel(FF)` 得到 hull 基；按 hull 首行 0/1 分组后，两两比较列向量，相等的列对（组合去重）即置换前应相邻的配对列，由此重建置换 `permutation`。
- **find_swaps 启发式**：pqsigRM 的 `find_U_UV.py` 中的 `find_swaps` 针对 (U|U+V) 恢复列交换：构造 `J = [[I,I],[I,0]]`，`GPJ = GP * J` 后行化简；上右块秩为 `dimA` 前反复求解线性系统找可消去行的列交换。原文实测：对真正的 (U|U+V) 码循环体每轮能正常完成，但 `rank > dimA` 始终成立而陷入死循环，因此改编为循环计数 ≥3 即返回 1；对随机码则卡在 `solve_left` 求解上（1 秒超时或异常）。
- **超时即判别器**：把这个“结构恢复是否顺利”转化为时间侧信道——1 秒内跑完 → 结构化矩阵（decision=1）；超时或抛异常 → 随机矩阵（decision=0）。100 轮共 120 秒预算，平均每轮 1.2s，1 秒超时刚好可行。
- **为什么成立**：判别依据是原文实测的执行行为差异——结构矩阵下 `solve_left` 均能正常返回、循环体可顺利完成 3 轮（尽管 rank 不下降）；随机矩阵下 `solve_left` 求解卡住/抛异常。把 1 秒超时当作二值信号即可稳定区分两类输入。

## 触发条件

- 挑战给出经行混淆（随机矩阵左乘）与列置换混淆的 GF(2) 矩阵，并允许按轮交互（本例题 100 轮、120 秒）；
- 真矩阵来自 (U|U+V)（或类似可分块）结构，随机对照矩阵不具备该结构；
- 有 SageMath 环境与 pqsigRM 的 `find_U_UV.py` 等结构恢复脚本可改参数使用；
- 每轮可用约 1 秒做判定，且服务端不会因超时提前断开。

## 利用步骤

1. 从交互中读入大整数 a，按 `bin(a)[2:].zfill(110*200)` 还原为 110×200 的 GF(2) 矩阵 Hpub。
2. 计算 hull：`Hdual = Hpub.right_kernel().basis_matrix()`，`FF = Hdual.stack(Hpub)`，`hull = FF.right_kernel().basis_matrix()`。
3. 按 hull 首行把列号分成 0/1 两组，组内两两比较 `hull.T` 的列向量，相等即成对，得到列配对集合，展平成 `permutation`。
4. 取 `G = Hpub.right_kernel().basis_matrix()`，`GP = G[:, permutation]`，调用改好参数的 `find_swaps(GP)`（迭代 ≥3 次提前返回 1）。
5. 把步骤 2-4 封装进 `@func_set_timeout(1)` 的函数：正常返回 → 猜 decision=1；超时异常 → 猜 decision=0。
6. 循环 100 轮发送答案，服务端输出 flag（本例 `flag{...}`）。

## PoC

```python
import itertools, time
from itertools import chain
from func_timeout import func_set_timeout

F2 = GF(2); n = 200

# pqsigRM find_U_UV.py 的 find_swaps 启发式（略去 compute_equations/apply_swaps 细节，
# 关键改动：循环计数 c >= 3 时直接 return 1）
def find_swaps(GP, dimA=0):
    R = GP.ncols() // 2
    J = matrix.block([[matrix.identity(F2, R), matrix.identity(F2, R)],
                      [matrix.identity(F2, R), 0]])
    GPJ = GP * J; GPJ.echelonize()
    dim_VA = GPJ[:, :R].rank()
    equations_row, supp_U2 = compute_equations(GPJ)
    rank = GPJ[:dim_VA, R:].rank(); c = 0
    while rank > dimA:
        # ... 逐行 solve_left 求解并做列交换 ...
        rank = GPJ[:dim_VA, R:].rank(); c += 1
        if c >= 3:
            return 1
    return 1

@func_set_timeout(1)
def get_ans(Hpub):
    Hdual = Hpub.right_kernel().basis_matrix()
    hull = (Hdual.stack(Hpub)).right_kernel().basis_matrix()
    hullt = hull.T
    zeros = [i for i in range(n) if hull[0][i] == 0]
    ones  = [i for i in range(n) if hull[0][i] == 1]
    recov = []
    for S in (zeros, ones):
        for a, b in itertools.combinations(S, 2):
            if hullt[a] == hullt[b]:
                recov.append((a, b))
    pairs = {(min(x), max(x)) for x in recov}
    permutation = list(chain.from_iterable(zip(*pairs)))
    G = Hpub.right_kernel().basis_matrix()
    return find_swaps(G[:, permutation])

for i in range(100):
    re.recvuntil(b" ")
    a = int(re.recvline().strip().decode())
    Hpub = Matrix(F2, 110, 200, [int(b) for b in bin(a)[2:].zfill(110*200)])
    try:
        ans = get_ans(Hpub)   # 结构矩阵：完成 3 轮迭代后返回 1（不超时）
    except Exception:
        ans = 0               # 随机矩阵：超时/异常
    re.recvuntil(b" ")
    re.sendline(str(ans).encode())
```

## 变体与关联

- (U|U+V) 结构恢复是 code-based 密码分析（pqsigRM 签名方案）的标准手段；同类还有准循环（QC）码、hull 攻击等，思路都是“用 C ∩ C⊥ 的退化恢复列/块结构”。
- 该例把“结构恢复过程是否卡死”当判别器使用；同型思路可把任何“在真结构输入上能正常推进/求解成功，在随机输入上卡死或抛异常”的启发式（rank 下降、LLL 收敛、solve 成功）转成时间/异常侧信道二值 oracle。
- 同题另解（官方 Writeup 路线）：直接对收到的矩阵算 Gram 矩阵 C·Cᵀ，利用 (U,U+V) 结构下其秩 ≤100、随机矩阵满秩的差异做一次性区分，不需要做结构恢复，见 [[ctf-crypto-uuv-code-distinguisher-gram-matrix-rank]]；本卡为“结构恢复 + 超时侧信道”路线，两者为同一挑战的两条独立手法。
- 关联：[[ctf-crypto-gf3-hfe-uov-msolve-f4]]（求解器针对结构密码）、[[ctf-crypto-dilithium-like-exact-t-as-linear-system-secret-recovery]]（GF(2)/线性系统视角的密码题）。

## 检测与防御

- 出题/协议侧：避免让“结构恢复算法的复杂度差异”暴露给攻击者——每轮定时限不随输入变化、固定响应时间、在服务端先做常量时间预变换；或改用没有可用结构判别器的随机化实例。
- 本题为 CTF 交互题，无传统防御面；工程上对应“不要把可区分的内部结构与耗时暴露给对端”的侧信道原则。
- 分析侧：遇到 GF(2) 大矩阵 + 决策位交互，先求 hull、找重复列，再考虑补空间上的结构恢复。
