---
id: web-generic-xss-oidauth-prompt-base-javascript-scheme
title: 'oidauth/prompt 的 base 参数是 URL 且未校验 scheme：替换为 javascript: 伪协议即反射型 XSS（点击链接触发，可叠加点击劫持），同款组件横向分布于多个子域名'
type: scenario
domain: web
path: web/generic/xss
technique: oidauth-prompt-base-param-javascript-scheme-xss
tags:
- xss
- reflected-xss
- javascript-scheme
- openid
- oidauth
- saml
- clickjacking
- bug-bounty
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1347
  verified_at: '2026-12-17T06:13:03+08:00'
  notes: 已对照原文全文与图 01-02 核对：/oidauth/logout 跳转到 /oidauth/prompt?base=<URL>&return_to=...&splash_disabled=1、base 换成 javascript:alert(123); 后点击页面链接触发 XSS 且页面存在点击劫持、批量脚本 split("oidauth")[0] 拼路径并以响应含 Fady 判定、命中 20+ 子域名，均与原文一致；原文未展示组件源码与名称，confidence medium 合理；无 CVE、无版本，未设 affected_versions。dedup 无同链重复（候选 DOM js scheme 导航、Cognito javascript URI 等为不同组件/场景）。PoC 为原文脚本整理，未实测。
url: /docs/web/generic/xss/web-generic-xss-oidauth-prompt-base-javascript-scheme/
draft: false
kb_aliases:
- oidauth prompt XSS
- base 参数 javascript 伪协议 XSS
- oidauth/logout 重定向 XSS
- OpenID oidauth prompt 反射型 XSS
- javascript:alert(123) base 参数
---

## 一句话结论

一套 OIDC/OpenID 认证组件（`/oidauth/`）的 `oidauth/prompt` 页面把 `base` 参数当作链接地址输出，却不校验协议：把 `base` 换成 `javascript:alert(123)`，用户点击页面上的链接触发反射型 XSS；该页面同时可被 iframe 嵌入（点击劫持），两者可组合成一次点击触发。该组件部署在 20+ 个子域名上，可用同一路径和载荷批量验证。

## 原理

- 认证流程：`/oidauth/logout` 等入口会重定向到 `/oidauth/prompt?base=<URL>&return_to=...&splash_disabled=1`，`base` 用于构造页面上"继续前往"之类的可点击链接（原文：把 `base` 参数当 URL，替换成 `javascript:alert(123);` 后"通过单击页面中的链接触发了 XSS"）。
- 缺陷：`base` 参数的 scheme 未做白名单/校验，直接进入 `<a href>` 类 URL 上下文；`javascript:` 伪协议在用户点击时于当前源执行 JS，形成反射型 XSS（点击触发，非自动）。
- 放大：该 prompt 页面没有防框架嵌入保护，可被攻击者页面用 iframe 覆盖，诱导受害者点击"链接"——正好补上 XSS 需要的点击交互，构成 clickjacking + XSS 组合。
- 横向影响：同一认证库/模板被复制部署在大量子域名（原文 uberinternal.com 20+ 个子域名），路径与参数结构一致；只要用某一子域名找到端点，对其他子域名套同一路径即可批量发现同源漏洞。
- 批量判定：把 payload 设成 `javascript:alert(123);//Fady`（URL 编码后），若响应内容包含标记 `Fady` 即说明 `base` 被反射进页面 → 疑似存在漏洞。

## 触发条件

- 目标（子）域名使用含 `oidauth/prompt` 页面的同款 OpenID/OIDC/SAML 认证组件，且 `base` 参数可外部控制且落到链接 href。
- 受害者点击了构造链接中的可点击元素（或经点击劫持诱导点击）。
- 页面未对 `base` 做 scheme 白名单（或 `htmlspecialchars` 后仍保留 `javascript:`）。

## 利用步骤

1. 枚举子域名（原文用 aquatone），注意内部系统普遍 302 到统一 IdP（如 `uber.onelogin.com`）做 SAML 认证，重定向带 base64 的 `SAMLRequest`。
2. 解码 `SAMLRequest`（在线工具/Burp SAML 插件/自写 SAMLExtractor 批处理）拿到各应用的 ACS 回调 URL。
3. 对回调路径的同级目录 `dirsearch`（原文 `./dirsearch.py -u https://carbon-prototype.uberinternal.com:443/oidauth/ -ejson`）→ 发现 `/oidauth/logout` → 跟随跳转得到 `/oidauth/prompt?base=...&return_to=...&splash_disabled=1`。
4. 把 `base` 的值替换为 `javascript:alert(123);` 访问该 URL → 点击链接弹窗，确认反射型 XSS。
5. 批量：对 SAML 回调 URL 列表，取 `url.split("oidauth")[0]` + `"oidauth/prompt?base=javascript%3Aalert(123)%3B%2F%2FFady&return_to=%2F%3Fopenid_c%3D1520758585.42StPDwQ%3D%3D&splash_disabled=1"`，GET 后若响应含 `Fady` 判为 vulnerable。
6. 组合利用：页面可被 iframe 嵌入时，用点击劫持覆盖页面诱导点击链接触发 XSS。

## PoC

```python
import requests, urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from colorama import init, Fore
init()

with open("/home/fady/uberSAMLOIDAUTH") as urlList:
    for url in urlList:
        url2 = url.strip().split("oidauth")[0] + (
            "oidauth/prompt?base=javascript%3Aalert(123)%3B%2F%2FFady"
            "&return_to=%2F%3Fopenid_c%3D1520758585.42StPDwQ%3D%3D&splash_disabled=1"
        )
        request = requests.get(url2, allow_redirects=True, verify=False)
        doesit = "no"
        if "Fady" in request.content:
            doesit = "yes"
        print(url2, "Len:", len(request.content), "Vulnerable:", doesit)
```

```text
手工验证：
https://<host>/oidauth/prompt?base=javascript:alert(123);&return_to=...&splash_disabled=1
→ 页面出现可点击链接，点击触发 alert(123)
```

## 变体与关联

- 通用同类：URL 参数未校验 scheme 直接进 `href` → javascript: 伪协议（`web-generic-xss-filter-var-validate-url-javascript-scheme`、`web-generic-xss-dom-js-scheme-navigation-sink`）。
- 相关：点击劫持（iframe 覆盖诱导点击）目录 `web/generic/clickjacking`。
- 批量挖掘流程见同批 `pentest-recon-saml-oidauth-subdomain-same-endpoint-batch-recon`。

## 检测与防御

- 对 `base` 等 URL 参数做 scheme 白名单（仅 http/https）；输出到 href 前按 URL 上下文编码。
- 认证/提示页面加 `X-Frame-Options: DENY` 或 CSP `frame-ancestors 'none'`，阻断点击劫持组合。
- 检测：请求参数中出现 `javascript:`/`%3A` 伪协议；`oidauth/prompt` 被跨站 iframe 嵌入。
