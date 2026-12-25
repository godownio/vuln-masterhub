---
id: web-generic-xss-cache-storage-cache-put-overwrite-sw-static-js-persist
title: Cache Storage 缓存投毒持久 XSS：caches.open + cache.put 覆盖 SW/Workbox 优先读取的静态 JS 缓存条目，响应体拼 replay 源码并 setInterval 500ms 反复覆盖防刷回，每次页面加载执行投毒脚本
type: scenario
domain: web
path: web/generic/xss
technique: cache-storage-cache-put-overwrite-sw-static-js-persist
tags:
- xss
- service-worker
- cache-storage
- cache-poisoning
- persistence
- workbox
- browser
- cache-put
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:26:09+08:00'
  notes: 已对照原文 Cache Storage 段与代码核对（caches.open/cache.put 覆写、replay 自调用、setInterval 500ms、04.png 缓存预览）；未在真实浏览器复现。
url: /docs/web/generic/xss/web-generic-xss-cache-storage-cache-put-overwrite-sw-static-js-persist/
draft: false
kb_aliases:
- Cache Storage 投毒持久 XSS
- cache.put 覆盖静态 JS 缓存条目
- workbox 缓存被覆盖执行恶意代码
- 强缓存缓存污染持久化 XSS
- SW cache-first 缓存 JS 投毒
- setInterval cache.put 反复覆盖
---

## 一句话结论

站点注册了采用 cache-first 的 Service Worker（如 Workbox 预缓存/优先从 Cache Storage 读静态资源）时，攻击者只要已有一次同源 JS 执行机会（XSS、控制台注入等），就能用 `caches.open(name)` + `cache.put(new Request(静态 JS 的 URL), new Response(恶意 JS))` 把该静态 JS 在 Cache Storage 里的缓存响应直接覆盖成恶意脚本；恶意脚本末尾拼上 `;replay()` 自调用、再用 `setInterval(..., 500)` 每 500ms 重新 put 一次防被正常资源刷回。此后 SW 的 `caches.match(event.request)` 命中缓存并优先返回恶意 JS，受害者每次加载/刷新页面都会执行它——这是「强缓存」层的持久 XSS，原始注入点被修复后依然生效。

## 原理

- **Cache Storage 是页面/SW 代码显式读写的浏览器「强缓存」层**：按「源 + 缓存名」存放 `Request → Response` 条目，`caches.open(name)` 打开命名缓存，`cache.put(request, response)` 写入（同名 key 直接覆盖），`caches.match(request)` 按请求取回。它与 HTTP 协商缓存（`Cache-Control`/ETag）无关，不校验响应由谁写入，也不对资源内容做哈希校验；写与读只受同源脚本权限约束，不需要服务端配合。
- **cache-first 的 SW 读法**：常见写法是 `fetch` 监听器里先 `caches.match(event.request)`——命中则直接 `return res`，没命中才 `fetch` 回源并在 `fetch(event.request).then(...)` 里 `caches.open('v1').then(c => c.put(event.request, r.clone()))` 把响应写进缓存。Workbox 等库对预缓存静态资源的策略同样优先读 Cache Storage。于是某静态 JS/HTML 一旦在缓存里，后续请求不再回源，直接吃缓存里的 Response。
- **投毒点**：缓存以 Request（URL 等）为键、按 URL 命中，不区分该条目的 Response 来自回源还是脚本写入。任何同源脚本（XSS 载荷、被注入的 SW、页面控制台）执行 `cache.put(req, res)` 都会把原条目覆盖成攻击者的 Response；之后 SW 自己 `caches.match` 时就把这份 Response 当作静态 JS 返回给页面 `<script src=...>` 执行。
- **自维持（防刷回）**：只 put 一次的话，页面正常加载或 SW 回源重新缓存、版本更新可能把恶意条目冲掉。示例把 `replay` 函数源码拼进 payload：`new Response(payload + replay + ';replay()')`——被页面加载执行时先跑 `payload`（如 `alert(1)`），再执行 `;replay()` 重新 `setInterval` 每 500ms `cache.put(req, res.clone())`，使缓存条目持续被覆盖、始终是恶意脚本（DevTools → Application → Cache Storage → Preview 可见该资源内容被换成了投毒代码）。
- **与「注册恶意 SW」路线的关系**：注册攻击者控制的同源 SW（JSONP callback `importScripts(...)`、上传 JS 等）是换掉 SW 逻辑；本条不换 SW，而是污染既有 SW 优先读取的 Cache Storage 条目，在已有 cache-first SW 的站点上提供另一条持久化/复活途径；两者也可组合——恶意 SW 的 `fetch` 里用同样 `cache.put` 写法把被劫持响应常驻缓存。
- **边界**：前提是站点已有会用 `caches.match`/Workbox 预缓存并优先返回缓存的 SW，且攻击者能确定缓存名与目标静态 JS 的 Request URL（DevTools → Application → Cache Storage 可直接看缓存名和条目；示例代码里的 `name`/`url` 就是占位）；缓存键如带版本号/哈希、SW 更新时重建缓存或按版本清理旧条目，恶意条目可能被正常资源覆盖，需按站点策略重投；用户注销 SW、清除站点数据或站点下发 `Clear-Site-Data` 后失效；隐私窗口不落盘。

## 触发条件

- 目标站已注册 Service Worker 且采用 cache-first / Workbox 预缓存策略：静态 JS 会从 Cache Storage 直接返回而不回源；
- 攻击者已有一次同源 JS 执行机会（XSS、恶意 SW、可执行脚本的注入点，或可在同源页面上下文执行代码）；
- 已知目标 Cache Storage 的缓存名与目标静态 JS 的 Request URL（Application 面板可直接看）；
- 目标 JS 在缓存中已有条目（或正常加载后会被写入），使 `cache.put` 覆盖的是同一个 Request key；
- 浏览器未隔离清理站点数据（非隐私模式、无 `Clear-Site-Data`），SW 处于 activated 状态。

## 利用步骤

1. 打开 DevTools → Application → Cache Storage，记录站点 SW 使用的缓存名（如自定义 `v1` 或 workbox 前缀名）和想劫持的静态 JS 的 URL（如 `/static/reurl.js`），并确认该资源已作为条目存在。
2. 在同源上下文（控制台、XSS 载荷）执行投毒代码：`caches.open(name)` 打开该缓存；`new Request(url)` 作 key；`new Response(payload + replay + ';replay()')` 作值（`payload` 为要执行的恶意 JS，如 `alert(1);`）。
3. `cache.put(req, res.clone())` 写入并覆盖原条目；`replay()` 内 `setInterval(_ => cache.put(req, res.clone()), 500)` 持续覆盖，保持缓存条目为恶意脚本（Application → Cache Storage → Preview/Source 可见内容被替换、约 500ms 刷新一次）。
4. 受害者访问/刷新引用该静态 JS 的页面：SW 的 `caches.match(event.request)` 命中缓存并返回恶意 Response，页面 `<script src=...>` 执行它 → `alert(1)` 且 `;replay()` 再装一次定时器，每次加载重复执行，形成持久 XSS。
5. 即使原始 XSS 被修复、页面重开，只要 SW 与缓存仍在，该资源继续返回恶意脚本；清理需注销 SW 并清除站点数据。

## PoC

```javascript
// 在同源上下文（控制台 / XSS 载荷）执行；name、url 按目标站 Cache Storage 实际值替换
async function replay() {
  const name = 'xx';       // 目标站 SW 使用的缓存名（DevTools → Application → Cache Storage）
  const url  = 'xx';       // 被 workbox/SW 优先从缓存读取的静态 JS 的 URL
  const payload = `
alert(1);
`;
  let cache = await caches.open(name);
  let req = new Request(url);
  let res = new Response(payload + replay + ';replay()');   // 恶意 JS + 函数自身 + 立即调用
  setInterval(_ => {
    cache.put(req, res.clone());
  }, 500);
}
replay();
```

投毒后 SW 侧（cache-first 写法，说明为何会优先返回恶意脚本）：

```javascript
self.addEventListener('fetch', function (event) {
  event.respondWith(
    caches.match(event.request).then(function (res) {
      if (res) return res;                     // 命中缓存：直接返回（此时已是投毒后的 Response）
      return fetch(event.request).then(function (r) {
        caches.open('v1').then(c => c.put(event.request, r.clone())); // 没缓存才回源并写缓存
        return r;
      });
    })
  );
});
```

## 变体与关联

- **姊妹场景**：[[web-generic-xss-service-worker-persistent-response-rewrite]]（注册同源恶意 SW：JSONP callback `importScripts(...)`、上传 JS、`document.domain` 跨子域，SW 在 fetch 里 `respondWith` 改写响应）。本条不换 SW，而是污染既有 SW 的 Cache Storage 让被劫持的静态 JS 持续被执行；恶意 SW 注册后同样可用 `cache.put` 让投毒响应常驻。
- **其它缓存层投毒**：HTTP/CDN/代理缓存投毒（web/generic/cache-poisoning 下各卡，如未键标头、请求走私投毒静态 JS）与 AppCache 残留（[[web-generic-cache-poisoning-appcache-fallback-scope-hijack]]）是服务端/代理缓存层，本条是浏览器内 Cache Storage 层，不需要服务端或代理缺陷。
- **变体**：除静态 JS 外也可覆盖 SW 预缓存的 HTML/JSON（页面 fetch 后用 `eval`/`innerHTML` 消费时触发）；用 `caches.keys()` + `cache.keys()` 批量枚举缓存名与全部条目后定向投毒；`payload` 换成键盘记录、表单外带、二次跳转等脚本。
- **边界**：需已存在 cache-first SW 且缓存里有目标资源；缓存键带版本号/哈希或 SW 更新时重建清理旧缓存时恶意条目可能被冲掉，需重投；SW 注销、清除站点数据、`Clear-Site-Data` 后失效；隐私窗口不落盘。

## 检测与防御

- **用户侧排查**：DevTools → Application → Cache Storage 核对静态 JS 条目的响应内容（Preview/Source）是否被改成可疑脚本；注销可疑 SW 并清除站点数据。
- **站点侧完整性**：SW 返回缓存响应前做完整性校验（内容哈希/签名/SRI 对账），缓存键带版本并校验 manifest；不要默认「URL 命中缓存即可信」，更不要把可被同源脚本直接 `cache.put` 的条目当可信来源；静态资源用带内容哈希的文件名 + SRI。
- **检测**：关注同一 key 被高频 `cache.put` 覆盖（如每 500ms）、页面脚本里对静态资源 URL 调用 `caches.open`/`cache.put`、缓存 JS 内容出现 `replay` 自调用或 `setInterval` 特征；CSP 限制脚本来源。
- **根治**：消除同源脚本执行入口（XSS 是前提）；登出/敏感操作时下发 `Clear-Site-Data: "storage"`；对 SW 脚本与缓存条目做上线审核与完整性监控。
