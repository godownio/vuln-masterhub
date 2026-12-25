---
id: web-generic-xss-fixed-length-key-pad-payload-32-svg-onload
title: 固定长度（如 MD5 32 位）key 输入只校验长度不校验字符：用无意义前缀把 XSS 载荷补齐到精确长度，`12345678901<svg onload=alert(1)>` 恰为 32 字符
type: scenario
domain: web
path: web/generic/xss
technique: fixed-length-key-padding-xss-32-svg-onload
tags:
- xss
- input-format
- length-validation
- api-key
- md5-length
- svg-onload
- padding
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1347
  verified_at: '2026-12-17T05:43:11+08:00'
  notes: 已对照原文全文与图 04、09、10 核对：key 输入只按长度校验（示例 key 为 32 位十六进制串，长度不符返回 INVALID），载荷 12345678901<svg onload=alert(1)> 恰为 11+21=32 字符通过校验并弹窗，payload 与原文一致；原文未涉及具体软件版本，未设 versions；PoC 为按原文整理的 URL 与长度断言，未实测。
url: /docs/web/generic/xss/web-generic-xss-fixed-length-key-pad-payload-32-svg-onload/
draft: false
kb_aliases:
- 固定长度 XSS 绕过
- 32 位 key XSS
- MD5 长度 key 补齐 payload
- API key 长度校验 XSS
- key=12345678901<svg onload=alert(1)>
---

## 一句话结论

当 API key/哈希类输入框只做固定长度校验（如输入必须等于 MD5 的 32 个字符，否则返回 INVALID）而不校验字符集、且通过后原样回显到 HTML 时，只需用无意义字符把 XSS 载荷补齐到要求的精确长度：`12345678901<svg onload=alert(1)>` 共 11+21=32 字符，通过长度校验，回显即弹窗。

## 原理

- 应用把 key 类字段当作"格式固定"的输入：只比较 `strlen` / 长度等于示例 key 长度（如 MD5 32 位），不等于就 `INVALID`（原文图 09：`key=<svg onload=alert(1)>` 长度不符被拒）。
- 校验通过与否只看总长度，字段内容中的 `<`、`>`、空格等并未被黑名单或字符集限制。
- 载荷 `<svg onload=alert(1)>` 长度 21，前面垫 11 个数字 `12345678901` 后总长 32；服务端把整个 key 拼进响应（如 `Your API key is ...`），浏览器解析 `<svg onload=...>` 触发弹窗（原文图 10）。
- 之所以容易被漏测：自动化工具和人工检查通常对"格式固定"的字段直接放弃或只做少量变形，长度精确约束下 pad 思路不易被扫描器覆盖。

## 触发条件

- 输入字段存在固定长度校验（如 32 字符 MD5 长度），长度不符即拒绝。
- 校验只看长度（或宽松字符集），不限制 `<`/`>` 等字符。
- 校验通过后原样输出到 HTML（未编码）。

## 利用步骤

1. 观察字段的合法长度（示例 key 长度，如 MD5 的 32）。
2. 选一个最小 XSS 载荷（如 `<svg onload=alert(1)>`，21 字符），计算需要填充的字符数 = 目标长度 - 载荷长度。
3. 用任意无害字符（数字/字母）做前缀填充，使总长恰好等于目标长度：`12345678901<svg onload=alert(1)>`（32）。
4. 提交，页面回显 key 时执行。

## PoC

```text
https://target/input-formats.php?key=12345678901<svg onload=alert(1)>
```

```python
payload = '12345678901' + '<svg onload=alert(1)>'
assert len(payload) == 32   # 精确匹配 MD5 长度
```

```text
期望响应片段：Your API key is 12345678901<svg onload=alert(1)>
浏览器弹出 alert(1)
```

## 变体与关联

- 其它固定长度：16 / 40（SHA1）/ 64（SHA256）等，按同样方式填充；若允许前后缀，前缀填充即可。
- 若校验限定字符集为 `[a-f0-9]`（严格 hex 正则）则本绕过失效——先确认长度校验是否伴随字符集校验。
- 关联：长度受限场景的最短 payload `web-generic-xss-shortest-payload-script-src-idn-domain`、WAF 长度截断适配 `web-generic-xss-waf-cold-event-comma-operator-truncation`。
- 同批其它输入格式受限绕过：邮箱 FILTER_VALIDATE_EMAIL quoted local part、URL 校验的 javascript: 伪协议。

## 检测与防御

- 输出侧对任何字段统一 HTML 编码，不因"通过了格式校验"而跳过；模板默认转义。
- 若确实要校验 key 格式，应按预期字符集做严格正则（如 `^[a-f0-9]{32}$`）并拒绝其它字符。
- 检测：请求参数值恰好等于常见哈希长度且含 `<`、`onload` 等 HTML 特征；回显中出现未编码标签。
