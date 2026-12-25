---
id: ctf-reverse-shared-buffer-residue-compare-sign-bisect
title: 多命令共用字节缓冲区只清零前段：Compare 返回值最高字节残留在另一分支判决里，把相等 oracle 升级成大小 oracle 二分爆破秘密串
type: scenario
domain: ctf
path: ctf/reverse
technique: shared-buffer-residue-compare-sign-bisect
tags:
- ctf
- reverse
- oracle
- binary-search
- state-leak
- dotnet
- uninitialized-buffer
- protocol
- tcp
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1456
  verified_at: '2026-12-21T05:17:06+08:00'
  notes: 已对照原文与图片 08/11/12 核对：case 3 Compare 返回值按小端写 comm[4i..4i+3] 只回 Correct/Incorrect、case 2 num4=(n*n-n)/2/8 只清 comm[2]，n=6 时 comm[3] 残留 0x00/0xFF、判决 comm[0..3]==0 才 approve；同连接先 3 后 2 二分还原秘密串；原文 PoC 与正文大小方向注释相反已在卡内注明；无赛事名/题名/flag 原值。
url: /docs/ctf/reverse/ctf-reverse-shared-buffer-residue-compare-sign-bisect/
draft: false
kb_aliases:
- 共享缓冲区残留泄露
- 共享数组状态残留 oracle
- 比较结果符号字节泄露
- 部分清零缓冲区残留
- 相等 oracle 变大小 oracle
- 二分爆破秘密字符串
- 跨命令状态残留
---

## 一句话结论

同一连接上的多个协议分支共用一个可变 byte[] 缓冲区时：分支 A 把 `string.Compare(secret, line, Ordinal)` 的 int32 返回值按小端整体写进缓冲区（对外只回相等/不等）；分支 B 只用参数算出的长度 `(n*n - n)/2/8` 决定清零多少字节，n≤6 时最高字节（符号字节）不会被覆盖，而它的通过/不通过判决恰好读到了这块残留——于是二值判决变成「候选串比 secret 大还是小」的比较 oracle，与分支 A 的相等 oracle 配合即可逐字符二分还原 secret。

## 原理

- **共享状态是前提**：服务端每个连接对应一个会话对象，对象里持有定长 `byte[] comm`（案例为 4096 字节）作为所有协议分支的公共暂存区。同一 TCP 连接内先发 A 命令再发 B 命令，B 分支读到的就是 A 分支留下的字节。
- **分支 A：相等 oracle，同时把比较结果原样写回**。收 n 行输入后，各行的文本被存进 comm（`comm[0]` 放行数，文本从 `comm[1]` 起、行尾用 0 字节分隔）；另一线程对每行求 `int r = string.Compare(secret, line, StringComparison.Ordinal)`，并按小端写入 `comm[4*i .. 4*i+3]`（i 为行号）：

  ```
  comm[4*i]     = (byte)(r & 0xff)
  comm[4*i + 1] = (byte)((r >> 8) & 0xff)
  comm[4*i + 2] = (byte)((r >> 16) & 0xff)
  comm[4*i + 3] = (byte)((r >> 24) & 0xff)
  ```

  主线程随后只检查每行的 4 个字节是否全为 0，回 `Correct`/`Incorrect`。对外只暴露 `r == 0`（完全相等），r 的正负被丢掉。
- **分支 B：按参数截断的重置 + 读回残留**。图校验命令读入 n（节点数）、阈值、边列表，先做：

  ```
  int num4 = (n * n - n) / 2 / 8;      // 整数除法截断
  for (int i = 0; i < num4; i++) comm[2 + i] = 0;
  ```

  并把 `comm[0] = (byte)n`、`comm[1] = (byte)阈值`。n=6 时 `num4 = (36-6)/2/8 = 1`，只清零 `comm[2]`；n=5 时 `(25-5)/2/8 = 1` 同样只清 `comm[2]`。也就是说 `comm[3]` 不在任何重置范围内，保留的正是上一条命令留下的字节。判决条件是 `comm[0] == 0 && comm[1] == 0 && comm[2] == 0 && comm[3] == 0` 时通过（回 approve），其中 comm[0..2] 由图分支自身计算/改写，comm[3] 是残留；原文以「6 节点 / 阈值 6 / 0 条边」的组合实测，该分支的通过与否完全由 comm[3] 决定。
- **为什么符号字节能编码大小关系**：int32 小端存储时最高字节就是符号扩展字节——`r > 0` 时为 `0x00`，`r < 0` 时为 `0xFF`，`r == 0` 时也是 `0x00`。而 Ordinal 比较的语义是：secret < line 返回负、secret > line 返回正、相等返回 0。所以分支 B「通过（comm[3]==0）」等价于 line ≤ secret，「不通过（comm[3]==0xFF）」等价于 line > secret——一个二值判决泄露了完整的大小关系。
- **两 oracle 合成二分**：分支 A 给相等性，分支 B 给序关系，且 Ordinal 比较是字典序；对「已知前缀 + 候选字符」的候选串做区间二分，约 7 次探测即可定位一个可打印字符。若候选恰好是 secret 的完整前缀但更短，比较结果为正（secret 更长），二分仍单调；命中相等时分支 A 直接回 `Correct`，可作为终止条件。
- **成立边界**：比较必须是按字节/字典序的（Ordinal、strcmp、memcmp 类）；若比较前先做哈希/加密，或比较结果不以定宽有符号整数写回，则不成立。

## 触发条件

- 服务端同一连接（同一会话对象）内提供多类命令，且共用一个可变实例缓冲区（数组/byte[]）；
- 其中某命令把「秘密与输入的有符号比较结果」写进该缓冲区，但对外只暴露相等性（或更少）；
- 另一命令对该缓冲区的重置不完整——长度由输入参数经整数除法算出，导致小参数下尾部字节不被清零——且其对外判决会读到自己没写过的字节；
- 能在同一连接上连续发送两类命令（状态不能跨连接保留）；
- 参数范围允许触发截断（案例里 n 需满足 5 ≤ 阈值 ≤ 10、且 n=5/6 时 num4=1）。

## 利用步骤

1. 抓包看协议：几条命令、各自参数格式与回包文案；先手测「比较命令」是否只回相等/不等。
2. 用 dnSpy 之类工具反编译 .NET 程序集（案例无壳），逐个分支看对共享数组的读写：比较结果写到哪几个下标（注意小端布局与行号 i 的倍数）、图分支的重置循环范围如何由输入参数计算（注意整数除法截断）。
3. 算出「漏清零」的参数：让 `(n*n - n)/2/8` 最小（n 取 5 或 6 得 1，只清 comm[2]），再对照判决条件确认剩下的 comm[3] 就是比较结果的最高字节。
4. 同一连接上先发比较命令（1 行候选串即可，结果落在 comm[0..3]）：回 `Correct` 即命中；否则再发图命令（n=6、阈值 6、边数 0），由 approve/disapprove 读出候选相对 secret 的大小。
5. 逐字符在 0x20..0x7e 上二分：以「已知前缀 + 字符中点」为候选，按大小关系收缩区间；注意候选若为真正的下一字符但 secret 更长时比较为正（候选偏小），区间最终收敛到 `lo = 真字符 + 1`，取 `hi` 作为真字符继续下一字符；直到分支 A 回 `Correct`。
6. 第一次探测前用已知方向的样例（如空串或明显偏小/偏大的串）自校准 approve 与大小的对应关系（见 PoC 注释）。

## PoC

```python
from socket import socket
import time

HOST, PORT = "target", 1337       # 目标服务

def oracle(cand: bytes):
    """0 = 候选与 secret 完全相等；1 = 候选偏小（secret 更大）；-1 = 候选偏大"""
    s = socket(); s.connect((HOST, PORT))
    # 分支 A：相等性 oracle，同时把 Compare 结果写进 comm[0..3]
    s.send(b"3\n")                 # 命令字：字符串比较
    s.send(b"1\n")                 # 1 行输入
    s.send(cand + b"\n")
    res = b""
    while b"Correct" not in res and b"Incorrect" not in res:
        time.sleep(0.1); res += s.recv(4096)
    if b"Correct" in res:
        s.close(); return 0
    # 分支 B：图校验的判决读回 comm[3]（n=6 -> num4=1，只清 comm[2]）
    s.send(b"2\n6\n6\n0\n")        # 节点 6 / 阈值 6 / 0 条边
    res = b""
    while b"approve" not in res:   # 两条回包文案都含 approve 子串
        time.sleep(0.1); res += s.recv(4096)
    s.close()
    # 由代码推导：Compare(secret, cand) > 0（候选偏小）-> 最高字节 0x00 -> approve
    if b"does not approve" in res:  # comm[3]=0xFF -> Compare < 0 -> 候选偏大
        return -1
    return 1

flag = b""
while True:
    lo, hi = 0x20, 0x7e
    hit = False
    while lo <= hi:
        mid = (lo + hi) // 2
        r = oracle(flag + bytes([mid]))
        if r == 0:
            flag += bytes([mid]); hit = True; break
        if r > 0:  lo = mid + 1     # 候选偏小
        else:      hi = mid - 1     # 候选偏大
    if hit:
        print("secret:", flag); break
    flag += bytes([hi])             # 收敛到 lo = 真字符+1，真字符为 hi
    print(flag)
```

（原文所附 PoC 对 approve/disapprove 与大小的映射注释方向与原文正文推导相反——正文说「输入 text < flag 返回正数、comm[3]=0、回 approve」，本卡按代码与正文推导记述；实际使用时先用已知样例探测一次方向，方向相反就把 oracle 的两个返回值对调。）

## 变体与关联

- 变体：若另一分支的重置不是按长度截断而是按偏移/索引越界（例如只清 `comm[2..2+k)` 而判决读 `comm[3]`），同样成立，关键只在于「判决读了没被本次命令写过的字节」。
- 变体：比较结果写回不是 int32 小端而是 int64/unsigned，符号字节位置与取值（0x00/0xFF、0x00/0x80 等）随之变化，按比较函数的实际编码取对应下标即可。
- 变体：若分支 B 的判决不回显文字而是只改响应长度/状态码，可用响应差异代替文案判断。
- 关联：[[ctf-reverse-output-prefix-oracle-byte-brute]]（本地程序 stdout 回显当进度 oracle，逐字节枚举）；
- 关联：[[ctf-reverse-branch-counter-fingerprint-oracle-char-brute]]（分支计数表当指纹 oracle）；
- 关联：[[ctf-reverse-exit-code-index-oracle-byte-brute]]（把失败下标编码进 exit code 当 oracle）；
- 关联：[[ctf-pwn-heap-residual-uninitialized-read-flag]]（同属「未初始化/残留内存被读取」族，那条是堆残留直接读 flag，本条是残留字节流进判决做侧信道）。
- 边界：秘密串必须是按字节字典序比较的固定串；若是哈希/密文比较，或比较结果被立即截断为布尔值（不写回定宽整数），则无符号位可用。

## 检测与防御

- 服务端设计：不要在多个协议分支间共用同一可变缓冲区；每条命令使用局部缓冲并在处理前整体清零；判决条件只依赖本命令显式写入的字段，禁止用「整块数组是否全 0」这类依赖残留值的判断。
- 若必须复用缓冲区，比较结果这类敏感中间值不要写进共享区，或者写回后立即覆盖；对外只回布尔值时，确保内部表示不落任何可被其它分支读到的持久状态。
- 检测视角：审计 .NET/Java 服务端单例或会话对象中的 byte[] 字段，搜索「for (i=0;i<len/8;i++) buf[2+i]=0」这类由输入参数决定长度的部分清零循环，以及以「数组前几字节是否全 0」为通过条件的判决；远程黑盒角度看，同一连接上「先发送一类命令再发送另一类命令」后行为/文案发生变化即为状态残留信号。
