---
id: web-generic-xss-closure-base-path-prototype-pollution-data-uri-script
title: '污染 Object.prototype.CLOSURE_BASE_PATH 劫持 Closure 依赖加载：goog.require 从 data: URI 执行攻击者脚本'
type: scenario
domain: web
path: web/generic/xss
technique: closure-base-path-prototype-pollution-data-uri-script
tags:
- xss
- prototype-pollution
- closure-library
- script-loader
- data-uri
- client-side
- dom-xss
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V984
  verified_at: '2026-11-21T01:07:09+08:00'
  notes: '已对照原文与图14核对：CLOSURE_BASE_PATH 全局读取落原型链（base.js:252 obj[CLOSURE_BASE_PATH] 插桩见图14）、data: 拦截依赖路径的 PoC 与原文逐字一致；原文未给出弹窗截图，data:,alert(1)// 执行链为按 PoC 的推断，卡内已注明 data: 脚本限制需实测；原文未标版本故不设 affected_versions'
url: /docs/web/generic/xss/web-generic-xss-closure-base-path-prototype-pollution-data-uri-script/
draft: false
kb_aliases:
- CLOSURE_BASE_PATH 原型污染
- Closure 依赖加载劫持
- goog.require data URI 脚本
- base.js 原型污染 XSS
- Closure 任意 JS 加载
---

## 一句话结论

Closure Library 的 `base.js` 从全局变量 `CLOSURE_BASE_PATH` 读取依赖脚本的基础路径，该全局读取会落到 `Object.prototype`；攻击者在 `base.js` 加载前污染 `Object.prototype.CLOSURE_BASE_PATH = 'data:,alert(1)//'`，后续 `goog.require` 动态加载模块时生成的 script 标签就指向 data: URI，浏览器把攻击者内容当作脚本执行，形成任意 JS 执行/ XSS。

## 原理

- Closure Library 开发模式下通过 `goog.require` 动态插入 `<script>` 加载依赖，脚本 URL 由基础路径 `goog.basePath`（可由全局 `CLOSURE_BASE_PATH` 覆盖）加上模块相对路径拼成。原文插桩记录到 `base.js:252` 对 `obj["CLOSURE_BASE_PATH"]` 的读取。
- 全局变量在浏览器中解析为 `window` 上的属性；`window` 自身没有 `CLOSURE_BASE_PATH` 时，属性读取会沿原型链落到 `Object.prototype`。因此污染 `Object.prototype.CLOSURE_BASE_PATH` 等价于设置了该全局覆盖值。
- 把值设为 `data:,alert(1)//`：拼接后的脚本 src 变为 `data:,alert(1)//<模块路径>`，`//` 把追加的路径变成注释，浏览器将 `alert(1)` 作为 data: 脚本执行。攻击者可以把 `alert(1)` 换成任意 JS，在页面源下执行。
- 该手法不依赖 sanitizer 的白名单缺陷，而是劫持库的脚本加载基础设施；只要页面在污染后调用 `goog.require` 加载尚未加载的模块就会触发。
- 本质是「全局配置变量」被原型链上的攻击者数据覆盖，且加载器允许 data: 等非预期协议作为脚本源。

## 触发条件

- 页面加载 Closure Library 的 `base.js`，并在运行期用 `goog.require` 动态加载依赖（未编译/开发模式，或仍按模块加载）。
- 攻击者能在 `base.js` 执行前写入 `Object.prototype.CLOSURE_BASE_PATH`（前置脚本、原型污染 gadget、可控参数先于库处理等）。
- 浏览器允许 data: URI 作为 script src（现代浏览器对顶层脚本的 data: 限制需按目标实测；原文环境可执行）。
- 污染后页面确实触发至少一次模块加载。

## 利用步骤

1. 在 `base.js` 加载前污染：`Object.prototype.CLOSURE_BASE_PATH = 'data:,alert(1)//';`
2. 页面加载 `base.js`，`goog.basePath` 采用污染值。
3. 页面执行 `goog.require('goog.html.sanitizer.HtmlSanitizer')` 等，加载器插入 `src="data:,alert(1)//goog/...js"` 的脚本。
4. 浏览器执行 data: 内容中的 JS；把 `alert(1)` 换成窃取 cookie/token、发起 CSRF 或投递后续 payload 的代码。

## PoC

```html
<script>
  Object.prototype.CLOSURE_BASE_PATH = 'data:,alert(1)//';
</script>
<script src=https://google.github.io/closure-library/source/closure/goog/base.js></script>
<script>
  goog.require('goog.html.sanitizer.HtmlSanitizer');
  goog.require('goog.dom');
</script>
```

上述顺序执行后，`goog.require` 触发从 data: URI 加载脚本，弹出 `1`。

## 变体与关联

- 变体：把 data: 内容替换为任意 JS payload；若目标浏览器限制 data: 脚本，可改用同源可写的上传路径、JSONP 回调或可控 CDN 路径作为 `CLOSURE_BASE_PATH`。
- 关联：[[web-generic-xss-closure-sanitizer-attribute-whitelist-prototype-pollution]]——同一 Closure 技术栈的原型污染利用，那张卡污染属性白名单放行 onerror，本卡劫持依赖加载器执行完整脚本。
- 关联：[[web-generic-xss-prototype-pollution-html-sanitizer-whitelist-bypass]]——同一「原型污染 → 客户端 XSS」大类，但本卡目标是脚本加载基础设施而非 sanitizer 白名单。
- 关联：[[web-nodejs-prototype-pollution-library-sinks]]——原型污染入口/sink 参考。
- 限制：编译打包后的 Closure 应用通常不再运行 `base.js` 动态加载，失效；污染晚于 `base.js` 加载或页面不再调用 `goog.require` 时不成立；CSP 的 script-src 未允许 data: 时被拦截。

## 检测与防御

- 检测：页面加载前出现对 `Object.prototype.CLOSURE_BASE_PATH` 的写入；network 中出现 `data:` 作为 script 源的请求；`goog.basePath` 异常。
- 防御：升级/修补 Closure Library，读取 `CLOSURE_BASE_PATH` 改为自有属性检查并限制协议为同源/HTTPS；生产环境使用编译后的 bundle、不在运行期动态加载；入口拒绝原型键、避免不可信数据深合并；CSP 明确限制 script-src，禁止 data: 与不可信源。
