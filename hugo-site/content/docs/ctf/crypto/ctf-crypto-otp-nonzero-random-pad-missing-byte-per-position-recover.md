---
id: ctf-crypto-otp-nonzero-random-pad-missing-byte-per-position-recover
title: OTP 每字节随机填充不含 0：同一位置多次采样时 c=p⊕f 永远不会等于 f，密文列中唯一没出现过的字节就是明文字节
type: scenario
domain: ctf
path: ctf/crypto
technique: otp-nonzero-random-pad-missing-byte-recover
tags:
- ctf
- crypto
- otp
- xor
- known-plaintext
- sampling
- missing-byte
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:27:40+08:00'
  notes: 已对照原文核对：PHP 随机填充 random_int(1,255) 非零（不含 0 字节）、每请求 20 行 hex、外层 300 次采样脚本与原文一致；c=p^f 缺值即明文字节的推导成立；无受影响版本（CTF 题），cve=[]。
url: /docs/ctf/crypto/ctf-crypto-otp-nonzero-random-pad-missing-byte-per-position-recover/
draft: false
kb_aliases:
- 非零随机填充 OTP 缺失字节
- OTP 缺失字节
- 未出现字节即明文
- 随机填充非零 盲解
- otp missing byte
- 拒绝 0 字节的 OTP
---

## 一句话结论

服务端每次用 `random_bytes_not_null()` 生成与 flag 等长、只含 1..255（**没有 0 字节**）的随机 padding，输出 20 条 `pad ^ flag` 的 hex。因为 padding 字节永远不为 0，某位置的密文 `c = p ^ f` 永远不等于 `f`（`c = f` 当且仅当 `p = 0`）；对同一位置采样足够多次（每请求 20 条、重复 100~300 次），256 个可能值里唯一没出现过的字节就是该位 flag。脚本用 `res_list[50][256]=True` 记候选，把所有出现过的值标 False，最后每列剩下的 True 即明文字符。

## 原理

- 题目代码（PHP 节选）：

```php
function random_bytes_not_null($len)
{
    $result = '';
    for($i = 0; $i < $len; $i++)
        $result .= chr(random_int(1, 255));
    return $result;
}
// ...
for($i = 0; $i < 20; $i++) {
    // X ^ 0 = X, so we want to avoid null byte to keep your secret safe :)
    $padding = random_bytes_not_null(strlen($flag));
    echo bin2hex($padding ^ $flag)."\n";
}
```

- **异或双射与缺失值**：对固定明文字节 `f`，`c = p ^ f`。当 `p` 遍历 1..255 时 `c` 遍历 `{0..255} \ {f}`——因为 `p = 0` 被 `random_int(1,255)` 排除，而 `c = f` 当且仅当 `p = 0`。所以 f 这一列永远缺席。
- **采样量**：一次请求给 20 条（20 个独立 p）；请求 300 次 ≈ 6000 次采样，某个非 f 值被漏掉而 f 又被覆盖的失误概率极小；原文外层循环 300 次，并称 100 次左右就够。每列长度就等于 `strlen($flag)`（脚本按 50 列建表）。
- **脚本数据结构**：`res_list = [[True]*256 for i in range(50)]`；每读到一个 hex 字节就把 `res_list[列][值] = False`；最后每列扫 256 个值仍为 True 者 → `chr` 拼回 flag。
- **为什么成立**：OTP 的密钥流必须均匀覆盖全字节空间；代码为了「避免 null 字节泄露明文」反而排除了一个值，让密文分布缺了一个可被观测的符号，等价于每列一个字母的已知明文泄露。

## 触发条件

- 加密为 `c = p ^ f`，p 逐字节独立均匀随机（OTP）；
- p 的取值空间有缺口（如不允许 0 字节 / 只取 1..255），且缺口对应映射的「不可达值」唯一；
- 攻击者可反复请求同一明文的密文（无限 oracle），明文长度固定或可推断（列数）。

## 利用步骤

1. 读代码找 padding 生成缺陷：`random_int(1, 255)` 不含 0。
2. 反复请求带 `?issue_otp=...` 的入口，解析响应里每行 hex 为字节数组（20 行/次）。
3. 维护 `res_list[列][字节]` 布尔表，把每次出现的值标 False。
4. 采样 100~300 次后，每列唯一 True 的字节即 flag 该位；拼起来得到 flag。

## PoC

```python
import requests
from bs4 import BeautifulSoup

url = "http://<host>/otp/?issue_otp=a"
res_list = [[True] * 256 for _ in range(50)]

for _ in range(300):
    r = requests.get(url)
    text = str(BeautifulSoup(r.text, "html.parser"))
    for line in text.splitlines():
        line = line.strip()
        if len(line) < 2 or len(line) % 2:
            continue
        for k in range(len(line) // 2):
            res_list[k][int(line[2 * k:2 * k + 2], 16)] = False

flag = ""
for i in range(50):
    for j in range(256):
        if res_list[i][j]:
            flag += chr(j)
print(flag)
```

（原文脚本用 `re.findall("[^\n]*\n", text)` 取行，再 `int("0x"+j[k*2:k*2+2],16)`。）

## 变体与关联

- [[ctf-crypto-xor-keystream-reuse-known-plaintext]]：OTP 密钥流复用的 two-time pad（多密文）；本卡是「单密文可无限采样 + 密钥空间有缺口」的缺失值恢复。
- 变体：padding 取值受限（如 `<128`、只取某字符集）或分布不均 → 改统计/缺失集合；每次只给一条 → 增加请求次数；多字节缺口可逐列做集合差。
- 边界：padding 用 `random_bytes`（允许 0）时该列 256 值都可能出现、缺失法失效；p 非均匀无缺口时只能按频率偏差估计。

## 检测与防御

- 修复：OTP 的随机字节必须覆盖 0..255 全空间（如 `random_bytes(strlen($flag))`）；别为了「避免 null 泄露」剪掉密钥空间。
- 这不是常规线上漏洞，多见于 CTF 题；若线上有类似「同一明文反复用随机数异或」的接口，应加认证、限频并改用 AEAD。
