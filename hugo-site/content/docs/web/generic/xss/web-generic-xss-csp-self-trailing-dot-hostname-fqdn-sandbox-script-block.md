---
id: web-generic-xss-csp-self-trailing-dot-hostname-fqdn-sandbox-script-block
title: CSP 'self' 与域名尾点（FQDN trailing dot）拆分：用 host. 访问页面使 origin 主机串与裸域脚本 URL 不匹配，'self' 放行的保护性 sandbox.js 被 CSP 拦截不加载，显式白名单源与内联脚本照常执行
type: scenario
domain: web
path: web/generic/xss
technique: csp-self-trailing-dot-hostname-origin-mismatch-block-sandbox-script
tags:
- web
- xss
- csp
- trailing-dot
- hostname
- origin
- same-origin
- sandbox
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:30:11+08:00'
  notes: 已对照原文全文（无图）核对：CSP script-src 'self' + 显式 http://host:81/ + 'unsafe-inline'、nslookup 尾点与裸域同解析、http://host./?xss=... 使裸域 sandbox.js 不匹配 'self' 被 CSP 拦而显式白名单源脚本与内联 payload 照常执行，与原文预期解一致；原文未展开服务端对尾点 Host 的处理，卡内已标注。
url: /docs/web/generic/xss/web-generic-xss-csp-self-trailing-dot-hostname-fqdn-sandbox-script-block/
draft: false
kb_aliases:
- CSP 尾点绕过
- 域名加 . 绕过 CSP
- trailing dot CSP self
- host. 与 host 不同域
- 利用 CSP 禁止加载 sandbox
- FQDN trailing dot origin
---

## 一句话结论

当页面 CSP 用 `script-src 'self' <显式主机白名单源> 'unsafe-inline'` 放行脚本来加载保护性沙箱脚本（sandbox.js 写成同域 URL）时，改用带尾点的 FQDN 访问页面（`http://host./?xss=...`）：DNS 上 `host.` 与 `host` 解析到同一主机（尾点表示根域），但浏览器按 origin 主机字符串精确比较，不认为 `host.` 与 `host` 同域——CSP 的 `'self'` 取文档 origin `http://host.`，匹配不到以裸域 URL 加载的 `http://host/js/sandbox.js`，沙箱脚本被 CSP 拦截而不执行；而 CSP 里显式写死主机的绝对白名单源（如 `http://host:81/`）按脚本 URL 的主机串比较仍照常加载，`'unsafe-inline'` 的内联 payload 也照常执行，页面于是在「沙箱未加载」状态下运行攻击者的 JS。

## 原理

- **CSP 两种来源匹配方式不同**：`'self'` 等同文档 origin（scheme+host+port 字符串）；显式 host 白名单源（如 `http://host:81/`）则把脚本 URL 的 host 与白名单表达式写死的 host 字符串比较。两者都不对 hostname 的尾点做归一化（不会把 `host.` 当成 `host`）。
- **DNS 上尾点等价**：`host.` 末尾的点表示 DNS 根域名，解析结果与 `host` 相同（原文用 `nslookup localhost.` 与 `nslookup localhost` 对照，都解析到 127.0.0.1）。
- **为什么能拦掉 sandbox**：页面在 `http://host./` 下 origin 为 `http://host.`（端口 80）。页面里的同域沙箱脚本 `http://host/js/sandbox.js`（端口 80）本靠 `'self'` 放行；由于 host 串 `host` ≠ `host.`，`'self'` 不匹配 → 沙箱脚本被 CSP 拦截。同时页面加载的 `http://host:81/...` 脚本与 CSP 中显式列出的 `http://host:81/` 源主机串字面一致，仍被放行；`'unsafe-inline'` 允许内联脚本执行 payload。
- **为什么成立**：浏览器对 origin/host 的判定基于 URL 解析出的主机字符串，不会先做尾点归一化；而网络层（DNS/路由）会正常解析带尾点域名。原文访问带尾点的 URL 即拿到含 xss 输入的页面（服务端对带尾点 Host 的处理未展开，原文未给服务端细节）。
- **本质**：CSP 白名单是按字面主机串匹配的。页面自身 origin 的主机串可由攻击者选一个「网络等价但字符串不同」的别名（FQDN 尾点），就能让只靠 `'self'` 加载的防护脚本失效，而显式主机白名单与内联脚本不受影响。

## 触发条件

- 页面响应带 CSP，`script-src` 同时含 `'self'`（用于加载同域的保护脚本，如沙箱/防御 JS）与显式主机白名单源/`'unsafe-inline'`；
- 能用带尾点的 hostname 访问同一服务（DNS 接受 FQDN 尾点；服务端 vhost/应用不拒绝该 Host 并仍回显攻击者输入）；
- 浏览器按字面主机串比较文档 origin 与 CSP host-source（不归一化尾点，2019 年时的 Chrome 即如此）；
- 攻击者 payload 仅依赖内联脚本或显式白名单源即可执行。

## 利用步骤

1. 读 CSP 与页面：确认 `script-src` 中靠 `'self'` 加载的沙箱脚本 URL 是裸域/同域，且另有显式主机白名单源与 `'unsafe-inline'`。
2. 构造带尾点 URL：`http://host./?xss=<payload>`（`host` 换成目标域名，payload 为内联脚本 JS）。
3. 访问后页面 origin 为 `http://host.`，沙箱脚本 `http://host/js/sandbox.js` 不匹配 `'self'` 被 CSP 拒绝加载（控制台可见 CSP 报错），显式白名单源脚本与内联 payload 正常执行。
4. 在无沙箱状态执行目标 XSS payload（如读取被隐藏函数源码 / 执行任意 JS）。

## PoC

```
# 原访问：沙箱正常加载，payload 受沙箱 hook 限制（如 Function.prototype.toString 被置 noop）
http://host/?xss=alert(get_secret)

# 尾点域名访问：页面 origin 主机串为 host.，sandbox.js 的 http://host/js/sandbox.js 不再匹配 'self'，被 CSP 拦截
http://host./?xss=alert(get_secret)
```

前提 CSP 形如 `default-src 'self'; script-src 'self' http://host:81/ 'unsafe-inline';`（原文目标即此结构，payload 一行即可）。

DNS 尾点等价示例（原文）：`nslookup localhost.` 与 `nslookup localhost` 均解析到 127.0.0.1；但浏览器不认为 `host` 与 `host.` 同域。

## 变体与关联

- **变体**：尾点同样可作用于其它按 hostname 字符串比较的安全判断（cookie Domain、origin 白名单、重定向校验、CSP 其他指令的 `'self'`），只要网络层把 `host.` 解析到同一主机。
- **关联**：[[web-generic-xss-csp-self-jsonp-callback-bypass]]、[[web-generic-xss-csp-nonce-base-uri-relative-script]]、[[web-generic-xss-csp-self-proxy-error-iframe-typeerror-name-onerror-eval]]（其他 CSP `'self'` 绕过）、[[web-generic-xss-csp-allowlist-google-oauth-revoke-jsonp-callback]]（白名单源绕过）；同文的 [[web-generic-xss-sandbox-document-all-innerhtml-hook-miss-body]]（另一种让沙箱失效的方式）。
- **边界**：需 `script-src` 中另有能执行 payload 的渠道（内联或显式白名单源）；若服务端对带尾点 Host 拒绝或 301 规范化到裸域，则不能用；浏览器对尾点的归一化行为可能随版本变化。

## 检测与防御

- **修复**：不要依赖 `'self'` 加载沙箱/保护脚本——把保护脚本的完整源写成显式 host 白名单（或用 nonce/hash 绑定 script 标签）；服务端把带尾点的 Host 规范化为规范域名或直接拒绝。
- **检测**：CSP 报告中出现 `host.` 文档加载裸域脚本被拒的记录；访问日志 Host 头带尾点；策略配置里 `'self'` 与显式源混用。
- **必要性**：客户端 CSP/JS 沙箱不是信任边界，敏感数据不应由客户端脚本自行决定是否出现在页面里。
