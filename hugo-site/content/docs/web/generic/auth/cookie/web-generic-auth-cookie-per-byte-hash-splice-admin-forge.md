---
id: web-generic-auth-cookie-per-byte-hash-splice-admin-forge
title: Cookie 签名伪造：逐字符独立哈希（每字符 16 位 hex 摘要可拼接）用随机用户名 Set-Cookie 作 oracle 集齐字符伪造 admin 会话
type: scenario
domain: web
path: web/generic/auth/cookie
technique: cookie-per-byte-independent-hash-splice-admin-forge
tags:
- cookie
- auth
- hash
- oracle
- splice
- base32
- forgery
- python
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T23:14:42+08:00'
  notes: 已对照原文核对：session_encode=base32(username)+'.'+hash_encode(username)、MDA.grouping 对每个字符单独 insert/hexdigest 后拼接（struct.pack('<hhhh') 每字符 16 hex）、get_username 随机 5 字符用户名下发 Set-Cookie 作 oracle、按字符取摘要块拼 H('admin') 与 base32('admin') 构成合法 cookie 均与原文源码/脚本一致；原文未给受影响版本，affected_versions 为空正确；PoC 为按原文脚本改写的示意。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-per-byte-hash-splice-admin-forge/
draft: false
kb_aliases:
- 逐字节独立哈希拼接
- base32 用户名 cookie 伪造
- hash oracle 拼接 admin
- 每字符哈希摘要拼接伪造
- 自定义哈希分块摘要伪造
---

## 一句话结论

当会话 Cookie 写成 `base32(username) + '.' + H(username)`，而 `H` 是「逐字符独立计算再拼接」的自定义哈希（每个字符单独 reset 状态、单独输出 16 位 hex 摘要，字符间互不影响）时，攻击者无需知道种子：只要服务端会对随机生成的用户名下发合法 Cookie（oracle），就能把随机用户名中出现的 `a`、`d`、`m`、`i`、`n` 五个字符各自的 16 位摘要片段抠出来拼成 `H('admin')`，再用 `base32('admin')` 拼出合法 Cookie，`session_decode` 验证通过后身份即变成 `admin` 拿到 flag。

## 原理

- **Cookie 结构**：`session_encode(info) = base32(info) + '.' + hash_encode(info)`；校验时 `session_decode` 按 `.` 拆两段，第一段 base32 解码成用户名，第二段用 `hash_verify(第二段, 用户名)` 比较 `hash_encode(用户名) == 第二段`。
- **自定义哈希逐字符独立**：`hash_encode(info)` 调 `MDA(seed).grouping(info)`，而 `grouping` 对每个字符单独 `insert(inBuf)` 再 `hexdigest()` 后拼接。`insert` 会先 `init()`：`random.seed(self.seed)` 重置 A/B/C/D，再 `update(单字符)`、`digest()` 输出 4 个 16-bit 字（struct.pack('<hhhh')）→ 每字符固定 16 个 hex 字符的摘要，且与位置、上下文无关。
- **等于逐位 MAC 可拼接**：`H(s) = d(s[0]) || d(s[1]) || ... || d(s[n-1])`，每个 `d(c)` 只取决于字符 `c` 与种子。这不是长度扩展，而是「分块独立」——任意字符串的摘要都能用各字符摘要拼接出来。
- **Oracle**：应用对没有有效 Cookie 的请求会 `get_username()` 生成随机 5 字符用户名并 `session_encode` 下发 Set-Cookie（第一段 base32 可直接解码出用户名，第二段是它的合法摘要）。攻击者对每个需要的字符请求若干次，在随机用户名里找到该字符的位置 `idx`，取 `info2[idx*16:(idx+1)*16]` 即得该字符摘要块。
- **拼接伪造**：集齐 `a/d/m/i/n` 五块按顺序拼成 80 位 hex 的 `H('admin')`，第一段换成 `base32('admin')`，得到 `user=...` 的合法 Cookie；`session_decode` 返回 `'admin'`，进入 `username == 'admin'` 分支输出 flag。
- **为什么省掉种子**：种子只影响 `d(c)` 的具体值，不影响「摘要按字符可拼接」这一结构；攻击者只要拿到每个字符的合法块即可。
- **边界**：若 `H` 对整串链式运算（如标准 MD5/HMAC）、或每个字符摘要长度不固定、或服务端不给随机用户名签发 Cookie、或第一段与第二段做了额外绑定/加密，则该拼接不成立。

## 触发条件

- 应用把用户名编码与签名直接放在 Cookie（如 `base32(username).hash(username)`），且签名算法对每个字符独立计算固定长度摘要后拼接。
- 服务端对未认证请求会生成随机用户名并下发其合法 `session_encode` 结果（oracle 可得）。
- 需要的目标用户名（如 `admin`）字符都落在随机用户名的字符集里（常见 `ascii_letters + digits`）。
- 校验只比对 `hash_encode(解码出的用户名) == cookie 第二段`，无其它绑定。

## 利用步骤

1. 读源码/反编译确认 `session_encode/decode` 格式与 `hash_encode` 实现：逐字符 `insert` 后 `hexdigest` 拼接、每字符摘要长度固定（16 hex）。
2. 重复请求首页（不带 Cookie），解析 `Set-Cookie` 的 `base32用户名.摘要` 两段；base32 解码第一段得到随机 5 字符用户名。
3. 对目标串 `admin` 的每个字符 `x`：直到随机用户名包含 `x`，取 `idx = username.index(x)`，把 `摘要[idx*16:(idx+1)*16]` 追加到 `h`。
4. 构造 `cookie = base32('admin') + '.' + h`，带上该 Cookie 请求首页；`session_decode` 通过并进入 admin 分支读取 flag。
5. 可推广到任意目标用户名（逐字符收集块即可）。

## PoC

```python
import requests, base64

TARGET = "http://target.example/"
lists = ['a', 'd', 'm', 'i', 'n']
h = ''
s = requests.Session()
for x in lists:
    while True:
        r = s.get(TARGET, headers={'User-Agent': 'chrome'})
        cookie = r.headers['Set-Cookie'].split('=')[1].split(';')[0]
        info, info2 = cookie.split('.')
        username = base64.b32decode(info).decode()   # 随机 5 字符用户名
        if x in username:
            idx = username.index(x)
            h += info2[idx * 16:(idx + 1) * 16]      # 该字符的 16 位 hex 摘要块
            break

forge = base64.b32encode(b'admin').decode() + '.' + h
print(requests.get(TARGET, headers={'Cookie': 'user=' + forge}).text)
```

## 变体与关联

- 同族「分块哈希/签名可拼接」与长度扩展、无分隔符拼接碰撞对比：[[crypto-hash-md5-length-extension-password-forge-admin]]、[[crypto-hash-hex-concat-no-separator-nibble-collision]]。
- 其它签名 Cookie 伪造场景：[[web-generic-auth-cookie-php-serialized-signature-forge]]、[[web-generic-auth-cookie-data-auth-sign-forgery]]（本卡的新点是「不泄密钥，靠已签随机消息的 oracle 拼接」）。
- 变体：若摘要按块（如 UUencode 块、分组）独立也可按块拼接；若服务端只给固定用户名签发 cookie 而无随机用户名 oracle，则需找其它已签样本来源（其他用户/日志）。
- 边界：摘要块长度不足 16 或字符间有链式依赖时不可拼接。

## 检测与防御

- **签名算法**：不要自造「逐字符独立」哈希；使用标准 HMAC-SHA256 对整个消息做带密钥的完整计算，密钥随机且保密（`secrets.token_bytes`）。
- **Oracle 与暴露**：对未认证请求不要签发「随机用户名 + 其合法签名」的 Cookie；Cookie 用服务端会话 ID 映射，不把用户名与签名直接暴露给客户端。
- **检测**：同一 IP 短时间大量匿名请求只取 Set-Cookie；Cookie 第一段 base32 解码为 `admin` 但其摘要由大量不同样本拼接特征（如异常请求序列）；登录/会话签名的 base32 用户名与 `.` 分隔自造格式。
- **加固**：校验使用 `hmac.compare_digest`；对签发接口限速；发现签名结构异常即拒绝。
