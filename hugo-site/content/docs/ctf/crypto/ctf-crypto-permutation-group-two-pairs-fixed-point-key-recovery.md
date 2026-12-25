---
id: ctf-crypto-permutation-group-two-pairs-fixed-point-key-recovery
title: 置换群三轮非交换加密 (x,y)→(y, x·k⁻¹·y·k)：由两组明密文对推出 k·A=B·k（A=x⁻¹·y3，B=y·x3），用不动点 i=B[i] 定种子 k[29]=58，再按 A[k[i]]=k[B[i]] 链式还原密钥置换 k
type: scenario
domain: ctf
path: ctf/crypto
technique: permutation-group-conjugate-relation-fixed-point-key-recovery
tags:
- ctf
- crypto
- permutation
- group
- non-commutative
- fixed-point
- key-recovery
- sha1
- conjugation
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1331
  verified_at: '2026-12-16T20:58:39+08:00'
  notes: 已对照原文全文核对（原文无图）：Permutation 乘法 (a·b)[i]=b[a[i]]、三轮 encrypt x,y=(y,x·k⁻¹·y·k) 化简得 k·A=B·k（A=x⁻¹·y3，B=y·x3）即 A[k[i]]=k[B[i]]；第二组 B2[29]=29、A2[58]=58 得 k[29]=58，第一组反向索引链式扩展得 8 组再补全 64 项，flag=sha1(str(k)) 循环记号；不动点下标已按原文数组核对，K 表首尾 0→59、63→21 与原文一致；PoC 按原文整理（未抄 flag 与完整 K 表），原文 Python 2 写法已标注。dedup：仅自身 exact，related 1（ctf-crypto-custom-bitcipher-known-plaintext-z3-key，Z3 解自定义比特密码密钥）非同链，保留；无比赛名/来源/URL；原文无受影响版本，未设 affected_versions。
url: /docs/ctf/crypto/ctf-crypto-permutation-group-two-pairs-fixed-point-key-recovery/
draft: false
kb_aliases:
- 非交换置换群加密
- Permutation 群密钥恢复
- kA=Bk 不动点
- 三轮置换加密
- permutation cipher key recovery
- 置换乘法不动点链
---

## 一句话结论

题目定义置换群 `Permutation`：乘法 `(a·b)[i]=b[a[i]]`，单位元为恒等排列，满足结合律但不交换；用随机 64 元置换 `k` 对一对置换做 3 轮 `(x,y)←(y, x·k⁻¹·y·k)`，给两组明密文对。由第 3 轮 `y3=x2·k⁻¹·y2·k = (x·k⁻¹·y·k)·k⁻¹·x3·k = x·k⁻¹·y·x3·k` 推出 `k·(x⁻¹·y3) = (y·x3)·k`，记 `A=x⁻¹·y3`、`B=y·x3`，则 `A[k[i]]=k[B[i]]`；在第二组找到 `B2[29]=29`、`A2[58]=58` 得 `k[29]=58`，再用第一组反向索引链式传播（8 步成环）并用第二组补全，恢复整个 `k`，按 `sha1(str(k))`（循环记号）得 flag。

## 原理

- **置换与群运算**：`Permutation(L)` 表示排列 `L`；`a*b = [b[a[i]] for i in range(n)]`（先走 a 再走 b），逆元 `inv()` 满足 `inv[L[i]]=i`；满足结合律但不交换，`k⁻¹·k = e`（恒等排列）。
- **加密变换**：`encrypt(m,k)` 令 `(x,y)=m`，循环 `M=3` 轮 `x,y = y, x · k⁻¹ · y · k`。第 1 轮：`y1 = x k⁻¹ y k`；第 2 轮：`x2=y1`、`y2 = x1 k⁻¹ y1 k = y k⁻¹ x k⁻¹ y k²`；第 3 轮：`x3=y2`、`y3 = x2 k⁻¹ y2 k`。
- **化简出双线性关系**：注意 `x2 = y1 = x k⁻¹ y k` 且 `y2 = x3`，所以 `y3 = x2 k⁻¹ y2 k = (x k⁻¹ y k) k⁻¹ x3 k = x k⁻¹ y x3 k`。左乘 `k x⁻¹`：`k x⁻¹ y3 = y x3 k`，即 `k·A = B·k`，其中 `A = x⁻¹·y3`，`B = y·x3` 都可由公开的明密文算出。
- **转为元素等式**：按乘法定义 `(k·A)[i] = A[k[i]]`，`(B·k)[i] = k[B[i]]`，故对所有 i：`A[k[i]] = k[B[i]]`。
- **不动点起步**：若 `B[i]=i`，则 `A[k[i]]=k[i]`，即 `k[i]` 是 A 的不动点。原文在第二组数据里找到 `B2[29]=29` 与 `A2[58]=58`（A2 的不动点），于是 `k[29]=58`。
- **链式传播**：已知 `k[i]=v`，在另一组取 `m = B1⁻¹(i)`（`B1[m]=i`）与 `j = A1⁻¹(v)`（`A1[j]=v`）：由 `A1[k[m]] = k[B1[m]] = k[i] = v = A1[j]` 且 A1 是置换，得 `k[m]=j`。反复迭代（原文以 `value=A1.index(value); i=B1.index(i)`）得一条 8 元链，回到已填元素即停；再用第二组/两组轮换把剩余元素逐一补满，得到完整 k 的 64 项表。
- **输出 flag**：题目 `flag = sha1(str(k)).hexdigest()`，`str(k)` 为 `cycles()` 循环记号 `(a b c)(...)`（从小到大遍历起点），需与原文格式逐字符一致。

## 触发条件

- 加密在有限群（置换群/矩阵群/一般非交换群）上进行，密钥 `k` 以 `k`/`k⁻¹` 两侧夹夹在轮变换中，轮数固定（本例 3 轮）。
- 同密钥下给出 ≥2 组明密文对（原文 n=2），且轮结构可化简为 `k·A = B·k` 形式（A、B 由公开数据可算）。
- 至少一组数据里 B 或 A 存在不动点（或短周期）可作种子；否则需多组数据联立。
- flag 由 k 的规范字符串表示做哈希/加密得到（需按原文 repr 或循环记号精确复现）。

## 利用步骤

1. 读源码：确认 `Permutation.__mul__` 的乘法方向（`result[i]=other[L[i]]`）、`encrypt` 的轮数 `M=3` 与公式 `x, y = y, x * k.inv() * y * k`、flag 生成 `sha1(str(k)).hexdigest()`。
2. 解析 `data.txt` 中两组 `(pt, ct)` 对：`pt=(x,y)`、`ct=(x3,y3)`。
3. 对每组计算 `A = x.inv() * y3`、`B = y * x3`（注意乘法顺序：按原文 `a*b` 是先 a 后 b 的写法）。
4. 在第二组找不动点：`B2.index(29)=29`、`A2.index(58)=58` → `k[29]=58`。
5. 用第一组反向索引链式扩展：`i=B1.index(i)`、`v=A1.index(v)`，填 `k[i]=v`，至回环（原文得 8 组）。
6. 用第二组及两组交替把剩余 56 个位置补齐（原文给出完整 K，0→59, 1→2, …, 63→21）。
7. `k = Permutation([K[0..63]])` → `str(k)`（`cycles()` 循环记号）→ `sha1(...).hexdigest()` → 拼出 flag。

## PoC

```python
from hashlib import sha1

class Perm:
    def __init__(self, L): self.L = list(L)
    def __mul__(self, o): return Perm([o.L[self.L[i]] for i in range(len(self.L))])
    def inv(self): return Perm([self.L.index(i) for i in range(len(self.L))])
    def cycles(self):
        elts = list(range(len(self.L))); out = []
        while elts:
            cur = []; i = elts[0]
            while i not in cur:
                cur.append(i); elts.remove(i); i = self.L[i]
            out.append(cur)
        return out
    def __str__(self):
        return "".join("({})".format(" ".join(str(e) for e in c)) for c in self.cycles())

# pairs: [( (x, y), (x3, y3) ), ...]  从 data.txt 解析两组明密文
A = [x.inv() * y3 for (x, y), (x3, y3) in pairs]   # A = x^-1 * y3
B = [y * x3 for (x, y), (x3, y3) in pairs]         # B = y * x3
# 关系: A[k[i]] = k[B[i]]
K = {29: 58}          # 由第 2 组 B2[29]=29、A2[58]=58 起步（不动点）
i, v = 29, 58
while True:           # 第 1 组链式传播
    i2, v2 = B[0].L.index(i), A[0].L.index(v)
    if i2 in K: break
    K[i2] = v2; i, v = i2, v2
# 再用 B[1]/A[1] 及两组交替补全 K 至 64 项（略），最后：
k = Perm([K[j] for j in range(64)])
print("flag{%s}" % sha1(str(k).encode()).hexdigest())
```

注：PoC 按原文脚本整理（原文 Python 2、`str(k)` 直接进 sha1，此处改 Py3 用 `.encode()`；flag 值/完整 64 项 K 未抄录，原文完整 K 见其 EXP 段）；未在本机复跑。

## 变体与关联

- 同族非交换群/置换 crypto 卡：[[ctf-crypto-matrix-group-dlp-determinant-reduce-pohlig-hellman]]（矩阵群 DLP 降维）、[[ctf-crypto-semidirect-product-small-order-discrete-log]]（半直积群）、[[ctf-crypto-quaternion-norm-dlp-bsgs]]（四元数）、[[ctf-crypto-sparse-group-fingerprint-mitm-xor-path]]。
- 变体：轮数 M=2/4/5 时同样做群化简，把所有 `k` 夹成 `k·A=B·k`（或 `A·k = k·B`）的双侧关系；若 B 无不动点，可用短环对应（由 `k·A=B·k` 迭代得 `k·A^m = B^m·k`，或换第 2 组）；一端数据只有 1 组时可能只能确定部分 k，需要另给关系/多组数据；密钥若是组合（如 k=k1·k2）则多变量，需更多对或 meet-in-the-middle。
- 边界：乘法方向/循环记号若与原文实现不同（`a*b` 先 b 后 a、`str(k)` 的主循环起点不同）会算错 k 或 hash；加密若每轮换新密钥或引入随机掩码，则化简不成立；非交换群中不能直接把等式除过去（`k=B·k·A⁻¹` 是错的，顺序不能换），必须回到元素映射或不动点传播。

## 检测与防御

- 检测（出题方/代码审计）：自研群/置换密码若同密钥暴露多组明密文对，并且轮变换可写成共轭/换位夹心形式（k⁻¹·x·k 等），检查是否存在 `k·A=B·k` 类不变量可被不动点/链式传播解出；检查 flag 是否直接由密钥字符串哈希（密钥一恢复 flag 即出，无额外防线）。
- 防御（设计）：使用标准认证加密/AEAD；若必须自定义，轮数足够且每轮用不同独立子密钥、加入随机 nonce/盐，避免把单密钥以双侧夹心形式反复使用；flag 不要取 `sha1(str(key))` 这类密钥直接可校验的派生（可改用对密钥的 HMAC 挑战/把密钥与 flag 分离），防止爆破/恢复后直接兑 flag。
