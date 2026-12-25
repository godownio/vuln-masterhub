---
id: crypto-hash-md5-concat-ambiguity-signature-reuse
title: 无分隔符哈希拼接的字段边界滑动：md5(secret+param+action) 用 /geneSign?param=flag.txtread 出签，等价于 param=flag.txt 且 action=readscan 的合法签名
type: scenario
domain: crypto
path: crypto/hash
technique: md5-concat-ambiguity-signature-reuse
tags:
- md5
- signature-forgery
- concatenation-ambiguity
- api-sign
- oracle
- secret-prefix
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1285
  verified_at: '2026-12-15T04:34:12+08:00'
  notes: 已对照原文源码与 3 张截图核对：md5(secret+param+action) 无分隔符拼接歧义（geneSign 签 flag.txtread 等价 param=flag.txt 且 action=readscan），案例签名与响应与截图一致；未复现
url: /docs/crypto/hash/crypto-hash-md5-concat-ambiguity-signature-reuse/
draft: false
kb_aliases:
- md5 拼接签名歧义
- 字符串拼接 签名复用
- signature concatenation ambiguity
- param 后缀挪进 action
- geneSign 拼接绕过
- 无分隔符签名边界滑动
---

## 一句话结论

当签名公式把多个字段无分隔符地拼进哈希（`md5(secret + param + action)`），且出签接口固定 `action="scan"`、`param` 完全由请求方给出时，字段边界可以"滑动"：请求 `/geneSign?param=flag.txtread` 得到的 `md5(secret + "flag.txtread" + "scan")` 与 `md5(secret + "flag.txt" + "readscan")` 是同一个字符串，于是该签名对 `param=flag.txt`、`action=readscan` 合法，把只签 scan 的 oracle 变成可签所需 action 的签名源，使 `"scan" in action` 与 `"read" in action` 两个分支同时触发。

## 原理

- 签名实现：`getSign(action, param) = md5(secret_key + param + action)`，无分隔符、非 HMAC。
- 出签接口（oracle）：`geneSign` 固定 `action = "scan"`，只把请求方给的 `param` 放进拼接串，返回 `md5(secret + param + "scan")`（param 先做 URL 解码）。
- 校验接口：从 cookie 取 `action`、从 query 取 `param`，验证 `md5(secret + param + action) == sign`；校验通过后按子串分发：`if "scan" in action` 执行扫描（`urllib.urlopen(param)` 读文件并写入 result.txt），`if "read" in action` 读 result.txt 回显。
- 边界滑动：`secret + "flag.txtread" + "scan"` 与 `secret + "flag.txt" + "readscan"` 逐字节相同。因此给 oracle 的 param 追加后缀 `read`，返回的签名就等价于 `param="flag.txt"`、`action="readscan"` 的合法签名。
- 于是直接构造 cookie `action=readscan; sign=<geneSign(param=flag.txtread)>`，请求 `/De1ta?param=flag.txt`：签名校验通过，action 同时包含 `scan` 与 `read` 两个子串，scan 分支先读 flag 写入 result.txt，read 分支把结果返回。
- 为什么成立：哈希只看到一整条字符串、看不见字段边界；只要攻击者能控制某个字段的尾部，就能把本应属于下一个字段的内容"搬"进自己的字段，从而改变校验时的字段切分。oracle 允许任意 param 时，等价于可对形如 `param'+action'` 的任意组合出签。
- 与同题 MD5 长度扩展解法的关系：长度扩展要按密钥长度拼 `\x80..padding`（二进制、依赖 secret 长度）；本解法是纯文本，不需要知道 secret 长度，也不需要处理 padding 字节。

## 触发条件

- 签名串多字段直接拼接且无分隔符（`md5(secret + a + b)`），字段边界在哈希输入中不可区分。
- 出签 oracle 把部分字段固定、其余字段由请求者原样控制（param 可含任意字符），且 oracle 与校验端的拼接顺序一致。
- 校验端按子串包含（`in`）而非全等枚举决定动作，或目标字段可以借位凑出所需值。
- 攻击者能控制提交的 action/param 且无需服务器额外校验（如 action 在 cookie 中可控）。

## 利用步骤

1. 读源码确认签名 `md5(secret_key + param + action)`、oracle 固定 `action="scan"`、校验从 cookie 取 action / query 取 param，且 action 用 `"scan" in action`、`"read" in action` 子串判断。
2. 选定目标 param（如 `flag.txt`），向 oracle 发 `/geneSign?param=flag.txtread`，得到 `sign = md5(secret + "flag.txtread" + "scan")`。
3. 该 sign 等价于 `param="flag.txt"`、`action="readscan"`：构造 cookie `action=readscan`、`sign=<上一步值>`，请求 `/De1ta?param=flag.txt`。
4. 校验通过后 scan 分支 `urlopen("flag.txt")`（urllib 支持无 scheme 纯文件名读本地文件）读取内容并写入 result.txt，同一请求的 read 分支回显 → 拿到结果。
5. 若 oracle 对 param 做了 URL 解码/过滤，按其解码后参与拼接的形式调整编码，使最终拼接串一致即可。

## PoC

```http
GET /geneSign?param=flag.txtread HTTP/1.1
Host: target
```

→ 响应体为 `md5(secret + "flag.txtread" + "scan")`（案例值 `7cde191de87fe3ddac26e19acae1525e`）。

```http
GET /De1ta?param=flag.txt HTTP/1.1
Host: target
Cookie: action=readscan; sign=7cde191de87fe3ddac26e19acae1525e
```

→ `{"code": 200, "data": "flag{...}"}`

说明：`/De1ta` 与 `/geneSign` 为题目源码路由字面量（PoC 所需）；`7cde...` 与 `flag{...}` 为案例值，实际以 oracle 返回为准；PoC 未在本机执行，仅用于授权测试。

## 变体与关联

- 同题另一解：[[crypto-hash-md5-length-extension-action-signature-oracle]]（同一 `md5(secret+param+action)` oracle 的 MD5 长度扩展，hashpump 追加 read）；扫描读文件用的原语：[[web-generic-ssrf-python2-urllib-local-file-scheme-bypass]]（无 scheme 纯文件名 / local_file: 读本地文件）。
- 变体：拼接顺序为 `secret+param+action` 时把后缀挪进 param；若顺序是 `secret+action+param` 则反过来用 param 前缀凑串。一般原则：oracle 固定字段与用户可控字段相邻且无分隔符时，用字符串搬移制造目标切分（如 `param+'read'` + `'scan'` = `param` + `'readscan'`）。
- 变体：同一思路可用于把签名"借用"给别的参数名或动作值，只要哈希输入串一致；遇到过滤器对长度扩展的二进制 padding 敏感时，此纯文本解法更稳。
- 边界：签名使用 HMAC、拼接带分隔符/长度前缀/结构化序列化（JSON、query-string 排序拼接）、oracle 不允许控制 param 尾部字符、或 action 校验为全等枚举时失效。

## 检测与防御

- 修复：签名改用 HMAC（`hmac.new(key, msg)`），字段用明确分隔符或长度前缀序列化（如 `k=v&a=v` 或 JSON）；校验一律基于结构化字段而非拼接字符串。
- 防御审计：排查所有 `secret + x + y` 形式的自制签名；oracle 与校验端拼接虽一致但边界必须显式分隔；action 用白名单全等比较，不用子串 `in`。
- 检测：出签接口 param 异常长或尾部带疑似 action 关键字的片段；同一 sign 对应不同 param/action 组合；请求 action 出现接口枚举之外的值（如 readscan）。
