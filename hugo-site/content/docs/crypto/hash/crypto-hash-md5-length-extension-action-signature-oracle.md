---
id: crypto-hash-md5-length-extension-action-signature-oracle
title: md5(secret+param+action) 签名 oracle 的 MD5 长度扩展：/geneSign 只签 action=scan，hashpump 追加 read 让 action 同时含 scan 与 read
type: scenario
domain: crypto
path: crypto/hash
technique: md5-length-extension-action-signature-oracle
tags:
- md5
- length-extension
- hashpumpy
- signature-forgery
- api-sign
- secret-prefix-mac
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1281
  verified_at: '2026-12-15T01:50:22+08:00'
  notes: 已对照原文核对：getSign=md5(secert_key+param+action)、geneSign 固定 action=scan、scan/read 子串分支、os.urandom(16) 密钥长度、hashpumpy.hashpump 用法及 19 偏移均与原文脚本一致；卡内 /De1ta 为题目源码路由字面量（PoC 所需）。
url: /docs/crypto/hash/crypto-hash-md5-length-extension-action-signature-oracle/
draft: false
kb_aliases:
- hashpumpy.hashpump
- MD5 长度扩展签名伪造
- geneSign oracle
- secret+param+action
- action=scan read 扩展
- os.urandom(16) 密钥长度
---

## 一句话结论

应用把请求签名写成 `getSign(action,param) = md5(secret_key + param + action)`，并提供一个只对 `action="scan"` 出签的 `/geneSign?param=` 接口时：由于 secret 是 16 字节固定长度（`os.urandom(16)`）、签名是 secret-prefix 的 MD5，可用长度扩展把已签名的 `secret+param+"scan"` 延伸成 `secret+param+"scan"+MD5padding+"read"`，对应把 cookie 里的 action 改成 `"scan"+padding+"read"`（param 不变）；服务端按 `"scan" in action`、`"read" in action` 两个分支依次执行，从而同时触发 scan（SSRF/读文件）与 read（回显结果），签名校验照样通过。

## 原理

- **secret-prefix MAC 的可扩展性**：MD5 按 64 字节分组迭代压缩（Merkle-Damgård），最终摘要就是处理完整个消息后的内部状态。已知 `md5(x)` 与 `len(x)`，就能把摘要作为初始状态续压任意后缀，得到 `md5(x || md5_padding || suffix)`，无需知道 x 前缀内容。
- **本题结构**：`getSign(action, param) = md5(secert_key + param + action)`，`/geneSign` 固定 `action="scan"`、`param` 由请求给出，返回该签名；`/De1ta` 从 cookie 取 `action`、从 query 取 `param`，校验 `getSign(action, param) == sign`（即 `md5(secret + param + action)` 与 sign 相等），然后 `if "scan" in action` 调 `urlopen(param)` 存结果、`if "read" in action` 读 result.txt 返回。
- **为什么需要扩展**：`/geneSign` 只允许签 `action="scan"`，想读结果需要 action 同时包含 `read`；签名覆盖 action，改 action 就过不了校验。但 `action` 在拼接串的**末尾**，从已给的 `md5(secret+param+"scan")` 做长度扩展即可在 `"scan"` 后追加数据。
- **构造**：`url = "local_file:flag.txt"`；`old_sign = requests.get('/geneSign?param='+url)`；`new_sign = hashpumpy.hashpump(old_sign, url+'scan', 'read', 16)` — 参数依次为原摘要、被签消息（不含 secret）、要追加的后缀、secret 长度 16。`new_sign[0]` 为新摘要；`new_sign[1]` 为 `url+'scan'+padding+'read'`，去掉前缀 `url`（`new_sign[1][19:]`）即得新的 action 值（含非打印的 MD5 padding 字节，需 `urllib.quote` 后放 cookie）。
- **为什么 secret 长度 16 可行**：`os.urandom(16)` 给出 key 长 16；长度扩展必须按 `len(secret)+len(msg)` 计算 padding，长度对不上则伪造签名失败。原文也提到若按 42 计算可换一种切分（换 input 内容）也能成。
- **与隐藏的 SSRF/LFI 原语组合**：action 变为 scan+read 后，`scan(param)` 用 `urllib.urlopen` 读 `local_file:` 路径（另见 Python2 urllib local_file 协议绕过卡），结果写 result.txt，同一请求的 read 分支把内容返回。

## 触发条件

- 签名方案是 `md5(secret || user_controllable || fixed_action)` 之类的 secret-prefix 拼接，secret 长度已知或可爆破。
- 存在给固定 action 出签的 oracle 接口（如 `/geneSign`），且 hash 输入中 action 位于可控部分之后。
- 业务用 `in`/子串判断 action（`"scan" in action`、`"read" in action`）来分派动作，追加数据即可同时满足多个分支。
- 攻击者能重新提交被扩展后的 action 与 sign（action 在 cookie/参数中可控）。

## 利用步骤

1. 读源码得到签名公式 `md5(secret_key + param + action)`、secret 长度（如 `os.urandom(16)`）与 oracle（只签 `action=scan`）。
2. 选定 param（如 `local_file:flag.txt`），调 `/geneSign?param=<url>` 拿 old_sign。
3. `hashpumpy.hashpump(old_sign, url+'scan', 'read', 16)` 得 new_sign 与扩展后消息 `url+'scan'+padding+'read'`。
4. 取 action = 扩展后消息去掉 `url` 前缀的部分（`new_sign[1][len(url):]`，原文脚本写死 `[19:]`），`urllib.quote` 处理 padding 字节。
5. 带 cookies `sign=new_sign[0]`、`action=quote(action)` 请求 `/De1ta?param=<url>`，同一请求内 scan+read 两分支都执行并返回 flag。

## PoC

原文脚本（hashpumpy 版）：

```python
import hashpumpy, requests, urllib

url = 'local_file:flag.txt'
r = requests.get('http://target/geneSign?param=' + url)
old_sign = r.content
new_sign = hashpumpy.hashpump(old_sign, url + 'scan', 'read', 16)
cookies = {
    'sign': new_sign[0],
    'action': urllib.quote(new_sign[1][19:])   # 19 = len('local_file:flag.txt')
}
r = requests.get('http://target/De1ta?param=' + url, cookies=cookies)
print(r.content)
```

`hashpump` 参数说明：`old_sign` 是 `md5(secret+'local_file:flag.txt'+'scan')`；`url+'scan'` 是被签消息本体；`read` 是要追加的后缀；`16` 是 secret 长度（若按 42 计算，则被签消息取 `'scan'` 即可）。

手工形式的长度扩展消息形如：

```text
scan\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00p\x01\x00\x00\x00\x00\x00\x00read
```

URL 编码后：`scan%80%00%00%00%00%00%00%00%00%00p%01%00%00%00%00%00%00read`

## 变体与关联

- 同原语但不同场景：[[crypto-hash-md5-length-extension-password-forge-admin]]（md5(secret||password) 密码哈希伪造后接管 admin）、[[crypto-hash-sha256-length-extension-append-field]]（SHA-256 长度扩展）。
- 变体：secret 长度未知时对 1..N 暴力试 keylen；oracle 的固定部分/拼接顺序不同（action 在前、param 在后）则调整被签消息与切分；SHA-1/SHA-256 同理。
- 关联：[[web-generic-ssrf-python2-urllib-local-file-scheme-bypass]]（本链 scan 回调的 `local_file:` 协议绕过读文件）。
- 边界：使用 HMAC 或 `secret || msg || secret`（双端 secret）后长度扩展失效；若 action 校验为全等白名单（`action === 'scan'`）而非子串包含，扩展后不能同时满足分支；param 自身参与签名时的 URL 编码需与校验代码一致。

## 检测与防御

- 签名构造改用 HMAC（`hmac.new(key, msg, hashlib.md5/sha256)`）或带密钥的签名库；不要用 `md5(secret || msg)` 这类自制 MAC。
- 校验用 `hmac.compare_digest` 常量时间比较；比较完整 action 枚举而非子串 `in`。
- 检测：请求 action/sign 中出现 `\x80`/长 padding 二进制、同一 param 对应多个 sign、action 异常长或含原 action 前缀；对 `/geneSign` 的批量调用限速。
