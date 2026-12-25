# XS-Leaks 与 CSS 注入

## 这层是什么

跨站侧信道、帧计数、CSS 选择器外带与浏览器解析差异。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [a 标签 ping 属性泄露当前 URL：hash 锚点点击触发 Ping-To/Ping-From 带出 CSRF token](web-generic-xs-leaks-anchor-ping-attribute-url-leak.md) | verified | medium | 2026-12-14 |
| [AppCache CACHE 字段跨域 URL 重定向 oracle：oncached/onerror 判断受害者是否登录（跳转发生）](web-generic-xs-leaks-appcache-cache-field-redirect-oracle.md) | verified | medium | 2026-11-17 |
| [AppCache NETWORK 白名单 + URL patterns/前缀匹配：泄露跨域跳转后的目标 URL（用户名、token），CVE-2020-6399/CVE-2021-21168](web-generic-xs-leaks-appcache-network-field-redirect-target-oracle.md) | verified | medium | 2026-11-17 |
| [Chrome(Linux) Cookie 库泄露的 cookiemonster 构造：已知 peanuts/saltysalt 密钥与固定 0x20 IV，选明文搜索 AES-CBC 密文块使存储密文按 UTF-16 解析为合法 CSS，读 Cookie 库并解密他人 cookie](web-generic-xs-leaks-chrome-cookie-aes-cbc-ciphertext-utf16-css-payload.md) | verified | medium | 2026-12-20 |
| [CSS @font-face unicode-range 字体按需下载：逐字符嗅探页面文本的字符集](web-generic-xs-leaks-css-unicode-range-charset-exfil.md) | verified | high | 2026-12-13 |
| [CSS @import 递归长轮询链（SIC）：单次注入免刷新连续重新评估样式表，逐字符外带](web-generic-xs-leaks-css-import-recursion-sequential-exfil.md) | verified | medium | 2026-12-13 |
| [CSS mix-blend-mode 混合模式渲染耗时边信道：在跨域 iframe 上堆叠 1×1 混合图层逐像素扫描，按渲染耗时判定像素颜色并重建用户名/头像/点赞状态](web-generic-xs-leaks-css-mix-blend-mode-timing-pixel-leak.md) | verified | medium | 2026-12-21 |
| [CSS 外带不可见元素：head/meta display:block 重新渲染，type=hidden 用兄弟组合器与 :has 转移触发点](web-generic-xs-leaks-css-invisible-element-selector-bypass.md) | verified | high | 2026-12-13 |
| [CSS 注入 + 自定义连字字体滚动条外带：零宽字形把候选串造成溢出，::-webkit-scrollbar 背景请求逐位爆破页面文本](web-generic-xs-leaks-css-ligature-font-scrollbar-exfil.md) | verified | high | 2026-11-17 |
| [CSS 注入属性选择器逐字符外带页面数据](web-generic-xs-leaks-css-attribute-selector-exfil.md) | verified | medium | 2026-11-05 |
| [CSS 注入并行泄露 CSP nonce：全部三字符子串一次外带，cross-fade/var 汇聚后按重叠关系复原](web-generic-xs-leaks-css-nonce-substring-parallel-exfil.md) | verified | medium | 2026-12-13 |
| [CSS 自定义属性 + var() 回退做条件请求 gadget：属性选择器命中才外带，隐藏 input 用 :has 父节点](web-generic-xs-leaks-css-custom-property-var-fallback-exfil.md) | verified | high | 2026-11-08 |
| [CSS 选择器时序攻击：jQuery $(location.hash) 选择器注入 + :has() 慢选择器右到左短路，同站同线程阻塞计时，逗号并列 + 二分搜索逐字符窃取 iframe 内 CSRF Token](web-generic-xs-leaks-css-selector-has-timing-jquery-hash.md) | verified | medium | 2026-12-20 |
| [file:// 资源无 Content-Type 被 Chrome 当 CSS 解析：本地恶意 HTML 用 link stylesheet 加载本地文件 + CSS 注入自定义属性经 getComputedStyle 泄露（Chromium 788936）](web-generic-xs-leaks-chrome-file-url-stylesheet-css-parse-local-file-leak.md) | verified | medium | 2026-12-20 |
| [Firefox 单注入点 CSS 外带：多 <style> 拆分 @import 长轮询 + HTTP/2 多路复用绕过 6 连接死锁](web-generic-xs-leaks-firefox-css-import-http2-single-injection.md) | verified | high | 2026-12-14 |
| [Parsley.js data-parsley-errors-container 选择器条件注入：把 CSS 属性选择器匹配变成 DOM 插入，劫持 bot 点击做逐字符侧信道](web-generic-xs-leaks-parsley-errors-container-selector-dom-oracle.md) | verified | high | 2026-12-14 |
| [STTF 命中触发懒加载 iframe 负载的耗时差分 oracle：CSP 禁止外连时借助同步 bot 逐字符爆破页面文本](web-generic-xs-leaks-sttf-lazy-iframe-load-latency-flag-oracle.md) | verified | medium | 2026-12-12 |
| [Swagger UI 远程 spec + RPO CSS 注入：属性选择器逐字符窃取 CSRF Token（CVE-2019-17495）](web-generic-xs-leaks-swagger-ui-rpo-css-injection-csrf-token.md) | verified | medium | 2026-11-08 |
| [Text Fragments 匹配 + 懒加载图片滚动外带：HTML 注入下用 #:~:text 二分爆破页面内 flag（lettering 逐字符分块，需 user activation）](web-generic-xs-leaks-text-fragments-lazy-image-scroll-leak.md) | verified | medium | 2026-11-17 |
| [Timeless Timing 攻击：两个请求同 TCP 包同时到达，用响应返回顺序的概率代替绝对耗时，经 HTTP/2 多路复用远程泄漏服务端处理差异](web-generic-xs-leaks-timeless-timing-response-order.md) | verified | high | 2026-11-15 |
| [XS-Leaks 帧计数配合 CSS pattern:valid 盲注窃取页面 Token](web-generic-xs-leaks-css-pattern-valid-frame-counting-token.md) | verified | high | 2026-11-05 |
| [XS-Leaks 帧计数：读取跨域窗口 window.length 推断页面状态](web-generic-xs-leaks-window-length-frame-counting.md) | verified | high | 2026-11-07 |
| [XS-Leaks 状态码 oracle：script onload/onerror 跨站区分 200 与 4xx/5xx](web-generic-xs-leaks-script-onload-status-code-oracle.md) | verified | high | 2026-11-07 |
| [XS-Leaks 登录状态探测：img onload/onerror 判断重定向终点是否为图片](web-generic-xs-leaks-img-onload-onerror-login-detect.md) | verified | high | 2026-11-07 |
| [XS-Leaks 缓存探测：用缓存命中与加载时间判断跨站状态相关资源](web-generic-xs-leaks-cache-probing.md) | verified | high | 2026-11-07 |
| [内建字体高度差 + ::first-line + 滚动条外带：按可见字符逐位恢复文本顺序](web-generic-xs-leaks-css-font-height-first-line-scrollbar-exfil.md) | verified | medium | 2026-12-13 |
| [实时同步样式场景的 CSS 逐字符外带：服务端更新可编辑样式，受害者免刷新连续泄露](web-generic-xs-leaks-css-live-style-update-iterative-exfil.md) | verified | medium | 2026-12-13 |
| [客户端 CSS 注入：location.hash 拼入 element.style.cssText 无转义，注入任意 CSS 声明覆盖样式；在 <style>/样式表上下文还可 @import 任意外部样式表；HTML 注入下用 img style=padding 覆盖全屏](web-generic-xs-leaks-css-injection-csstext-hash-import.md) | verified | medium | 2026-12-20 |
| [浏览器内 Timeless Timing 打 admin 搜索前缀：超大 POST body 阻塞 TCP 使两个 fetch 同包，按响应顺序/iframe onload 计时逐字符泄漏 flag](web-generic-xs-leaks-browser-tcp-congestion-search-prefix-oracle.md) | verified | medium | 2026-11-15 |
| [浏览器端局域网 IoT 设备发现：WebRTC 取内网 IP + 81 端口 RST/超时探活 + HTML5 端点错误消息指纹](web-generic-xs-leaks-browser-lan-iot-discovery-webrtc-port81-rst-error-fingerprint.md) | verified | medium | 2026-12-18 |
| [跨域 iframe onload + chrome-error://chromewebdata 导航结果 oracle：端口/资源存活探测与 XSS Auditor 盲注页面文本](web-generic-xs-leaks-iframe-onload-chrome-error-oracle.md) | verified | medium | 2026-11-17 |
| [跨浏览器端口扫描的 iframe onload 差异：Firefox 仅成功加载才触发 onload（1000 iframe 池）、Edge 有效端口跳 dnserror 页触发 onload / 无效端口仅 hash 变化不触发](web-generic-xs-leaks-browser-portscan-firefox-edge-onload-oracle-variants.md) | verified | medium | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
