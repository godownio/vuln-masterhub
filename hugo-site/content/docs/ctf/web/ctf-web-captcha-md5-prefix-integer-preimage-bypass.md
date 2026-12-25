---
id: ctf-web-captcha-md5-prefix-integer-preimage-bypass
title: 验证码只取 md5(随机数) 前 5 位并与提交值 md5 前缀比较：离线爆破整数原像 md5(i) 匹配前缀即可自动通过
type: scenario
domain: ctf
path: ctf/web
technique: captcha-md5-prefix-integer-preimage-bypass
tags:
- ctf
- web
- captcha
- md5
- preimage
- brute-force
- php
- session
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V928
  verified_at: '2026-11-17T21:32:58+08:00'
  notes: 已对照原文与图06核对：源码 ['code']=substr(md5(mt_rand().sha1(mt_rand)),0,5)、校验 substr(md5(['code']),0,5)!==['code']、爆破脚本与原文一致；图06 实际请求 cmd=无参 payload&code=70559 回显 flag，md5('70559')=4da8b5... 即前缀 4da8b，验证整数原像提交链路成立。修正：原卡『期望 16^5/2≈52 万、最坏 16^5』的统计表述有误（固定前缀每次命中概率 1/16^5，期望约 16^5≈105 万次且无硬上界），已改为正确表述；并将『无验码识别能力』改为需能从页面读到 5 位展示值（明文展示前提）。dedup top 候选为短信验证码 md5(手机号+码) 前端比对、captcha 客户端校验等，均非同链（new）。原文未标注组件版本，无 affected_versions/CVE。未验证点：脚本未复跑
url: /docs/ctf/web/ctf-web-captcha-md5-prefix-integer-preimage-bypass/
draft: false
kb_aliases:
- md5 前5位验证码绕过
- 验证码前缀碰撞
- md5(i) 前缀匹配
- Roamphp4-Rceme 验证码
- 会话验证码爆破
---

## 一句话结论

当服务端把 `substr(md5(mt_rand().sha1(mt_rand)),0,5)` 之类随机哈希的前 5 位存进 session 作为验证码并展示给用户，随后只校验 `substr(md5($_POST['code']),0,5) === $_SESSION['code']` 时，验证码空间只有 16^5≈104 万；攻击者可读取页面上展示的 5 个字符，离线枚举整数 i 计算 `md5(str(i))`，找到前缀相同的 i 作为提交值（每次尝试命中概率 1/16^5，期望约 16^5≈105 万次哈希），即可绕过该验证码比较、继续后续无参数 RCE 利用（前提是能从页面读到这 5 个字符，例如以明文展示）。

## 原理

- 校验比较的是“提交值 md5 的前 5 位”与“会话中保存的 5 个十六进制字符”，而不是与随机数本身比较；对攻击者而言这是一个仅 16^5 的哈希前缀空间。
- 会话验证码虽然由 `md5(mt_rand().sha1(mt_rand))` 生成，但只取前 5 位并直接展示给用户，因此不需要预测 `mt_rand` 的种子，也不需要还原随机串；直接对展示的 5 个字符做前缀原像搜索即可。
- `md5()` 计算极快，单机 Python 每秒可算数十万到上百万次；对固定前缀，每次尝试命中概率 1/16^5，平均约需 16^5≈105 万次哈希（算满 16^5 次时命中概率约 63%，无硬上界），原文脚本循环上限 2 亿次足以覆盖。
- 匹配到 i 后，提交 `code=str(i)`，服务端计算 `md5(str(i))` 的前 5 位与会话值相等，校验通过；随后代码进入真正危险的分支（原文为无参数 RCE 的 eval）。
- 该弱点本质是“验证码可预测/可碰撞”：短前缀 + 快速哈希 + 无尝试次数限制 + 无一次性绑定，使验证码退化为可离线求解的谜题。

## 触发条件

- 服务端验证码为短哈希前缀（本例 5 个十六进制字符），并在页面/响应中展示给用户。
- 校验方式为对用户提交值做同一哈希并比较前缀（`substr(md5($_POST['code']),0,5)`），而不是直接比较原始随机串或使用 HMAC。
- 无失败次数限制、无验证码刷新绑定；攻击者可反复提交同一会话的不同猜测。
- 攻击者能运行本地爆破脚本（普通 PC 即可）。

## 利用步骤

1. 打开页面获取展示的 5 位验证码（原文为会话中保存的 `substr(md5(...),0,5)`）。
2. 本地运行脚本枚举整数 i，计算 `hashlib.md5(str(i).encode()).hexdigest()`，当 `hexdigest()[0:5] == 验证码` 时输出 i。
3. 以该 i 作为 `code` 参数提交表单，服务端 `substr(md5($code),0,5)` 与会话值相等，验证通过。
4. 通过验证后立即发送真正的利用 payload（原文为无参数 RCE 的 `eval` 链）。
5. 若验证码在每次请求后刷新，重复步骤 1-3；脚本可自动化整个流程。

## PoC

```python
import hashlib
target = input("captcha: ").strip()          # 页面上展示的 5 位验证码
for i in range(1, 200000000):
    x = hashlib.md5(str(i).encode(encoding="UTF-8")).hexdigest()
    if x[0:5] == target:
        print("code =", i)
        break
```

```text
# 期望约 16^5≈105 万次迭代命中（无硬上界；原文脚本上限 2 亿次足以覆盖）
# 命中后将 i 作为 code 参数提交，再发送后续 RCE payload
```

## 变体与关联

- 若校验直接比较完整 md5（32 位）或使用 `hash_equals` 比较原始随机串，则原像空间不可行，本手法失效。
- 若验证码前缀长度增加 1 位，期望成本乘 16；增加限速/一次性验证码/绑定图形识别后成本显著上升。
- 关联 [[ctf-web-random-int-time-seeded-range-collapse]]：另一类 PRNG 弱点（时间种子可预测），本卡是不依赖种子的哈希前缀原像。
- 关联 [[crypto-hash-md5-digest-strcmp-nullbyte-truncation]]：同为 md5 比较逻辑缺陷，但那张卡是空字节截断/类型比较绕过，本卡是前缀空间爆破。

## 检测与防御

- 防御：验证码使用足够长的随机串并一次性使用，校验时用 `hash_equals` 比较完整值；提交后立即失效并绑定会话/IP，增加失败次数限制与速率限制。
- 防御：不要把随机数的短哈希前缀当作验证码，也不要在客户端展示可直接用于构造等式的值。
- 检测：同一会话短时间内大量提交不同 code、且成功前尝试次数接近 16^前缀长度 量级；验证码接口的失败率异常升高。
