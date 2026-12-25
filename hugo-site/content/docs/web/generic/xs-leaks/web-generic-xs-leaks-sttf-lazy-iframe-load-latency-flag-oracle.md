---
id: web-generic-xs-leaks-sttf-lazy-iframe-load-latency-flag-oracle
title: STTF 命中触发懒加载 iframe 负载的耗时差分 oracle：CSP 禁止外连时借助同步 bot 逐字符爆破页面文本
type: scenario
domain: web
path: web/generic/xs-leaks
technique: sttf-lazy-load-timing-prefix-oracle
tags:
- web
- xs-leaks
- text-fragments
- lazy-loading
- timing
- iframe
- html-injection
- csp
- chromium
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1088
  verified_at: '2026-12-12T20:42:39+08:00'
  notes: 已对照原文全文与7张图片核对：CSP default-src none、nonce、小写回显、admin bot 同步访问与 driver.get 拼接 path 均与原文一致；br+loading=lazy iframe 耗时差 oracle 与原文示例脚本一致；预期解 details/object 窗口计数未自证，已在变体中注明未建卡；标题正文无比赛名。
url: /docs/web/generic/xs-leaks/web-generic-xs-leaks-sttf-lazy-iframe-load-latency-flag-oracle/
draft: false
kb_aliases:
- Text Fragments 时间侧信道
- '#:~:text 卡顿探测'
- 懒加载 iframe 延迟 oracle
- bot 响应耗时爆破
---

## 一句话结论

当敏感文本只出现在 bot 会话渲染的页面里、且页面 CSP 为 `default-src 'none'` 封死「懒加载图片回连攻击者服务器」这类外带通道时，可以利用 Text Fragments（URL `#:~:text=`）做本地文本匹配：在注入的 HTML 中堆大量 `<br>` 与 `loading=lazy` 的 iframe，把「已确认前缀+候选字符」写进 fragment；命中时浏览器滚动触发一批懒加载 iframe 集中加载，把小内存容器拖慢数秒，于是「同步触发的 bot 请求耗时是否显著变长」成为可测的布尔 oracle，逐字符还原 flag。

## 原理

- **Text Fragments 是无 JS 的文本存在性判断器**：浏览器解析 `#:~:text=<textStart>`，只有文档文本包含该串才滚动到匹配处并高亮，未命中则无任何动作。
- **外带通道被 CSP 掐断的处境**：目标页 CSP 为 `default-src 'none'; script-src 'nonce-<random>'; style-src 'nonce-<random>'; base-uri 'none'; frame-ancestors 'none'`，外部图片/脚本/框架全部被禁，无法使用「命中后懒加载 `<img src=attacker>` 回连」这种常规回连 oracle。
- **把命中转成耗时**：该页把参数回显为 HTML，只要求回显文本全小写（标签本身不受限）。攻击者注入大量 `<br>` 把页面拉长，再放多个 `<iframe loading=lazy>`；视窗外的懒加载 iframe 默认不发起请求。STTF 命中引发滚动/布局变化，视窗外的一批 iframe 同时进入视窗开始加载，在小内存容器中造成明显负载，拖慢 bot 整个访问过程（原文以「目标容器内存很小」解释，具体瓶颈依环境而定）。
- **同步测量**：bot 触发接口是同步的（收到请求 → WebDriver 打开 URL → 返回跳转响应），响应耗时约等于 bot 访问耗时。命中时耗时明显拉长（原文经验阈值 >2s），未命中快速返回；以耗时差判断猜测串是否出现在页面文本（flag）中，与时间盲注同理逐字符推进。
- **fragment 投递**：bot 后端把请求行中的 path 原样拼接成内部 URL 后 `driver.get`，不剥离 `#`，攻击者在原始请求行中携带 `#:~:text=` 即可让 fragment 抵达浏览器，从而绕开 STTF 通常需要的用户激活前提（同源 HTML 注入 + `<meta http-equiv=refresh>` 是另一种投递方式）。
- 成立前提：页面存在反射型 HTML 注入；敏感文本渲染在 bot 访问的同一页面中（如 cookie 回显）；懒加载资源能造成可测的耗时差；浏览器为支持 Text Fragments 的 Chromium。

## 触发条件

- 反射型 HTML 注入点（可插入标签；大小写过滤只作用于回显文本时不影响标签）。
- 敏感文本渲染在 bot 访问的同页面中（例如从 cookie 读出后原样输出）。
- CSP 封锁外部资源回连（本场景的动机），但站内 iframe/懒加载资源可用。
- 可触发的 bot 入口，且其响应与 bot 访问串行或共享资源，耗时差可测（同步触发的 bot 接口最理想）。
- 浏览器支持 Text Fragments；通过原始请求行或同源 meta refresh 等方式让 fragment 抵达浏览器。

## 利用步骤

1. 确认注入点与敏感文本位置：页面把 cookie 中的 flag 原样渲染为文本；回显参数原样输出 HTML。
2. 构造页面：注入大量 `<br>` 拉长布局，再放几十个 `<iframe src=a loading=lazy></iframe>`；把「已确认前缀+候选字符」作为 STTF 文本放进 bot 访问 URL 的 fragment。
3. 向 bot 触发接口发送该 URL（原文用原始请求行携带 `#:~:text=`，bot 拼接 path 到内部 URL 后访问）。
4. 测量请求响应耗时：显著变长（原文 >2s）说明命中、候选字符正确；快速返回则错误。
5. 命中字符并入前缀，枚举下一字符；直到拼出完整 flag。

## PoC

最小化 payload（注入到回显参数，`<br>` 与 iframe 数量取几十量级，以能制造可测耗时差为准）：

```
/?awesome=<p><br><br>...<br><iframe src=a loading=lazy></iframe>...<iframe src=a loading=lazy></iframe>PREFIX_CANDIDATE#:~:text=PREFIX_CANDIDATE
```

耗时判定脚本（候选集逐字符，阈值按环境校准）：

```python
import time, requests
prefix = ""
for _ in range(64):
    for c in "abcdefghijklmnopqrstuvwxyz0123456789_{}":
        payload = "<p>" + "<br>"*200 + "<iframe src=a loading=lazy></iframe>"*100 + prefix + c
        url = "http://target/?awesome=" + payload + "#:~:text=" + prefix + c
        t = time.time(); requests.get(url, timeout=30); dt = time.time() - t
        if dt > 2:
            prefix += c
            print(prefix); break
```

原文示例脚本对单个字符逐个测耗时以演示 oracle；实际爆破按前缀递增（与时间盲注相同）。测量点应取与 bot 访问串行或共享资源的请求，否则耗时差不可见。

## 变体与关联

- 变体：命中后的可观测信号还可以是懒加载图片回连（CSP 允许外连时）——见 [[web-generic-xs-leaks-text-fragments-lazy-image-scroll-leak]]；本卡是其「外连被 CSP 封锁」时的耗时替代通道。
- 变体：原文转述的预期解还提出 STTF 可自动打开闭合的 `<details>`、`<object>` 仅在可见时建立 window 引用，从而把命中转为跨源可读的 `window.length` 帧计数，并可用同源 HTML 注入的 `<meta http-equiv=refresh>` 在无用户激活下触发 STTF；原文未展开细节，未单独建卡。
- 关联：窗口帧计数见 [[web-generic-xs-leaks-window-length-frame-counting]]；浏览器计时前缀 oracle 见 [[web-generic-xs-leaks-browser-tcp-congestion-search-prefix-oracle]]、[[web-generic-xs-leaks-timeless-timing-response-order]]。
- 边界：耗时差依赖容器资源与页面负载，环境不同阈值需校准；STTF 通常要求用户激活/完整导航，经 WebDriver 或 meta refresh 才可能生效；懒加载 iframe 被页面脚本清洗或浏览器不延迟加载时失效。

## 检测与防御

- 检测：URL/请求行中出现 `#:~:text=` 且伴随大量重复 iframe/br 的 HTML 注入；同一来源短时间大量近似请求且 fragment 文本递增；bot 访问耗时异常尖峰。
- 防御：对参数做 HTML 实体编码，禁止标签注入；CSP 保持 `default-src 'none'` 并补充 `frame-src 'none'`/`child-src 'none'`；限制单请求 HTML 体积与标签数量；bot 访问加入随机延时并限制资源，使耗时差不可测；敏感 cookie 不要渲染进页面文本。
