---
id: web-generic-auth-http-proxy-auto-resign-md5-sorted-key-api
title: Vue 站点前端 signature 校验的 HTTP 代理自动重签：signature=md5(按 key 排序的 key+value 拼接串 + 运行时 key)，key 直接从未授权 ?vcode/key 接口取得，tornado 代理为 sqlmap/burp 流量逐包重算 md5str/signature
type: scenario
domain: web
path: web/generic/auth
technique: frontend-signature-http-proxy-auto-resign-md5-sorted-key-api
tags:
- web
- auth
- signature
- md5
- js-reverse
- http-proxy
- tornado
- fuzz
- sqlmap
- burp
- parameter-tampering
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1311
  verified_at: '2026-12-15T21:44:38+08:00'
  notes: 已对照原文全文与2张图核对：map 泄露源码中 nameArr.map 拼 key+value 得 md5Str、requestStr += data.key、hexMd5、Object.assign(token/time/version:2/signature/md5Str)、qs.stringify，及 axios 拦截器 l += e.key 后 hexMd5，均与原文和抓包样例 md5str/signature 一致；POST ?vcode/key 空 body 请求与返回 data.key 固定、token 变化一致；proxy_add_sign 用法与 -s True 说明一致。未验证点：原文未明确该 key 接口是否鉴权（样例请求无 Cookie/鉴权头，卡内写未授权系按样例推断）；代理与重签 PoC 未复跑
url: /docs/web/generic/auth/web-generic-auth-http-proxy-auto-resign-md5-sorted-key-api/
draft: false
kb_aliases:
- signature 自动重签
- 前端加签 fuzz 代理
- proxy_add_sign
- md5str signature 校验绕过
- 排序参数拼接 md5 签名
- vcode/key 获取 key
- tornado HTTP 代理重签
- 签名校验 fuzz 绕过
---

## 一句话结论

当站点前端给每个请求参数附加 `signature`（改动任意参数就校验失败、无法直接 fuzz）时，可从暴露的前端源码/`.js.map` 定位签名逻辑：参数按键名排序后逐对拼接 `key+value` 得 `md5str`，再算 `signature = md5(md5str + key)`，其中 `key` 可直接从未授权 `?vcode/key` 接口取得（多次请求恒定）。把这段算法写进本地 HTTP 代理（tornado 实现），对 sqlmap/burp 发来的每个请求自动重算 `md5str` 与 `signature` 后转发，即可继续对业务参数做 fuzz。

## 原理

- **客户端 sign 必然可复现**：签名由前端 JS 计算——axios 请求拦截器在提交前给 data 附加 `token/time/version/signature/md5str`，算法与所需 `key` 对攻击者完全透明。
- **算法（原文从 JS 源码读出）**：
  - 遍历参数，`time` 覆盖为当前秒级时间戳（`Date.parse(new Date)/1e3`），`version` 覆盖为 2；排除名为 `key` 的字段；
  - 剩余参数按字段名排序（JS 用 `r[u].key > r[c].key` 冒泡交换），跳过空值（`"" !== e.value`）后拼接 `key+value` 得 `md5str`；
  - `signature = hexMd5(md5str + data.key)`（原文 `l += e.key, l = hexMd5(l)`，这里的 `e.key` 是 data 里的 key 字段）；
  - 最终 body = `qs.stringify({token, time, version:2, signature, md5str, ...原参数})`。
- **key 的来源**：不硬编码在 JS 里，而是一个初始化接口——`POST /xx/index.php/?vcode/key`（空 body）返回 `{"status":200,"data":{"key":"08e95876b4d844789c00b350c1dc3e5d","siteCode":"hervu"},"token":"..."}`。多次请求发现 `key` 不变、`token` 会变——攻击者无需逆向 key 的生成，直接调这个未授权接口拿固定 `key` 即可。
- **如何发现算法**：目标配置失误把 `*.js.map` 留在线上，Chrome DevTools 的 Sources 里能看到 webpack 源码树（原文先误以为 Chrome 自动解析 webpack，后更正为 map 文件泄露），全局搜索 `signature` 即看到签名代码；随后搜 `key` 找到 `getTokenKey` 函数及其请求 `?vcode/key`。
- **为什么做代理**：fuzz 时每个请求都要重新算 `md5str`+`signature`。把重算做进一个本地 HTTP 代理：sqlmap/burp 只当它是普通 HTTP 代理，代理对请求 body 重算签名后以自己的方式（可为 HTTPS）转发到源站；对工具而言目标只是正常 HTTP 服务（`-s True` 模式无需自签证书做 MITM）。
- **本地验证**：用抓包里的 `time/token/version` 与从接口拿到的 `key` 做 `hexmd5(md5str+key)`，结果与请求包中的 `signature=5af79f46836aa9d935615bee565ba9ab` 一致。

## 触发条件

- 目标请求带前端计算的签名参数（如 `signature` + `md5str`），改参数重放会失败。
- 前端 JS 可获取（bundle 可下载，或有 `.js.map` sourcemap 暴露便于定位签名函数）。
- 签名算法只依赖请求内字段 + 可获取的 `key`（硬编码在 JS，或像本文从公开接口直接取）。
- 攻击者能正常发起请求/持有会话 token（本例 token 由初始化接口下发）。

## 利用步骤

1. 抓包确认异常：改动参数后业务流程失败，参数中发现可疑的 `signature`/`md5str`。
2. 找签名实现：Sources 全局搜索 `signature`（有 `.js.map` 源码直接可读），读请求拦截器（原文在 app.js 的 axios request 拦截器）。
3. 复刻算法：确认排序（按 key 升序）、拼接规则（只拼非空值 `key+value`，排除 `key`/`md5str`/`signature`）、哈希（hexMd5）、二次拼接 `+ key`；`time`/`version` 被覆盖。
4. 找 `key`：搜 `getTokenKey` → `POST ?vcode/key` 拿 `data.key`（多次请求不变），或从前端断点/常量段取。
5. 本地验证：用抓包中的 `md5str` + `key` 计算 md5，应与包里的 `signature` 相同。
6. 写重签代理：tornado 起本地 HTTP 代理（如 8080），转发前按 `&` 拆出参数，排除 `md5str`/`signature` 后按 key 排序拼接得新 `md5str`，`md5(new_md5str+key)` 得新 `signature`，替换 body 旧值后转发；sqlmap/burp 把流量指到该代理即可继续 fuzz（https 目标用 `-s True` 由代理以 https 请求源站）。
7. 后续：对业务参数 fuzz，并检查服务端是否真正校验签名与授权依赖（签名绕过只是让参数可改）。

## PoC

```python
import hashlib

def update_post_body(body: str) -> str:
    key = "08e95876b4d844789c00b350c1dc3e5d"   # 来自 POST ?vcode/key 的 data.key（多次请求不变）
    parts = sorted(body.split("&"))              # 模拟 JS 对参数按 key 排序
    md5str = ""
    old_md5str = old_sign = ""
    for kv in parts:
        k, _, v = kv.partition("=")
        if k not in ("md5str", "signature", "key"):
            if v != "":                          # 原 JS 跳过空值
                md5str += k + v
        elif k == "md5str":
            old_md5str = v
        elif k == "signature":
            old_sign = v
    new_sign = hashlib.md5((md5str + key).encode()).hexdigest()   # signature = md5(md5str + key)
    body = body.replace(old_sign, new_sign).replace(old_md5str, md5str)
    return body
```

```text
# 启动本地 tornado HTTP 代理（proxy_add_sign 思路；-s True 时由代理以 HTTPS 请求源站，代理端无需自签证书）
python proxy_add_sign.py -p 8080            # 源站 HTTP
python proxy_add_sign.py -p 8080 -s True    # 源站 HTTPS

# 把扫描工具流量交给代理：sqlmap --proxy=http://127.0.0.1:8080；或 Burp 上游代理指向 127.0.0.1:8080
```

## 变体与关联

- 变体：`key` 若硬编码在 JS 中则直接取用（无需 key 接口）；算法可换 HMAC、嵌套 JSON 排序序列化或二次 MD5，但「从 JS 复刻 + 代理层重签」的框架相同。
- 变体：重签载体除独立 tornado 代理外，也可做成 Burp 插件/autoDecoder 回调/BurpCrypto ExecJs/JS-RPC 等（见关联卡）。
- 关联：[[web-generic-auth-nested-md5-sign-reverse-forgery]]（嵌套排序序列化 + md5(base) 二次哈希的 sign 复现）、[[web-generic-auth-js-signature-jsrpc-autodecoder]]（JSRPC+autoDecoder 动态代签）、[[web-generic-auth-jsrpc-mitmproxy-signature-header-injection]]（mitmproxy 上游代理注入签名头）、[[tools-burp-burpy-execjs-sign-resign-msgid]]、[[tools-burp-js-debug-sign-reverse-java-extension-resign]]、[[code-analysis-reverse-obfuscation-frontend-request-sign-reverse-resign]]（多案例签名逆向总卡）、[[pentest-recon-sourcemap-leak-frontend-source-restore-api-discovery]]（.js.map 泄露还原源码）。

## 检测与防御

- 检测：请求中 `md5str`/`signature` 与参数同变；同一 token 短时间大量不同参数值的规范化重复请求（fuzz 特征）；`.js.map` 被外部访问。
- 防御：不要让未授权接口返回签名所需的 `key`（`?vcode/key` 应绑定会话/风控并有时效与行为约束，避免成为公开常量）；签名/防篡改应结合服务端密钥（HMAC）、时间戳与 nonce 防重放；生产关闭 `.map` 输出；服务端对签名通过的请求仍要做对象级授权与频控。
