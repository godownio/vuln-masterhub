---
id: web-generic-xss-phpwcms-image-zoom-show-base64-attr-xss
title: phpwcms image_zoom.php 的 show 参数 base64 解码后拼进 img 标签属性区：strip_tags 防不住属性注入，?onerror= 触发反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: phpwcms-image-zoom-base64-show-attribute-xss
tags:
- php
- phpwcms
- cms
- xss
- reflected
- attribute-injection
- base64
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1289
  verified_at: '2026-12-15T05:18:37+08:00'
  notes: 已对照原文与 img/05 核对：show 经 base64_decode → explode('?') → strip_tags 后落入 img 属性区（$width_height），payload base64 解码为 ?onerror="alert(1)" 与原文一致；原文仅称最新版，未设版本；未本地复现。
url: /docs/web/generic/xss/web-generic-xss-phpwcms-image-zoom-show-base64-attr-xss/
draft: false
kb_aliases:
- phpwcms image_zoom XSS
- show base64 属性注入
- strip_tags 属性区 XSS
- <img src> 属性逃逸
- onerror 属性注入
---

## 一句话结论

phpwcms 的 `/image_zoom.php` 把 `$_GET["show"]` 做 `base64_decode` 后 `explode('?', $img)` 拆成 `$img` 与 `$width_height` 两段，各自 `strip_tags` 后输出到 `<img src="<?php echo $img ?>" alt="" border="0" <?php echo $width_height ?>>`；`strip_tags` 只能防“闭合后新建标签”，内容落在已有 `<img>` 标签的**属性区**，于是 `show=base64('?onerror="alert(1)"')` 把 `$width_height` 变成额外属性在浏览器执行 XSS。

## 原理

- **源码**（/image_zoom.php）：
  ```php
  $img = base64_decode($_GET["show"]);
  list($img, $width_height) = explode('?', $img);
  $img = str_replace(array('http://','https://','ftp://'), '', $img);
  $img = strip_tags($img);
  $width_height = strip_tags($width_height);
  $img = urlencode($img);
  ...
  <img src="<?php echo $img ?>" alt="" border="0" <?php echo $width_height ?>>
  ```
- **上下文是属性区**：`$width_height` 在 `border="0"` 之后以裸 HTML 属性输出，没有引号包裹。`strip_tags()` 只会删掉 `<...>` 标签，不管属性/事件处理器；所以 `$width_height = onerror="alert(1)"` 合法成为 `<img>` 的新属性——`src` 因 `urlencode` 无法利用，但 `onerror` 属性会在图片加载失败时执行。
- **payload**：原文用 `base64_encode('?onerror="alert(1)"')` = `P29uZXJyb3I9ImFsZXJ0KDEpIg==`（截图里 `show=P29uZXJyb3I9...`），访问后弹 alert(1)。
- **为什么成立**：输出编码要按“HTML 上下文”处理——属性值上下文与标签上下文不同，白名单/`strip_tags` 不能跨上下文兜底。

## 触发条件

- 目标部署 phpwcms 且 `/image_zoom.php` 可访问。
- 参数 `show` 未做编码；`strip_tags` 允许内容进属性区。
- 浏览器解析 `onerror` 等事件属性。

## 利用步骤

1. 访问 `image_zoom.php?show=<base64(payload)>`。
2. payload 构造：`?onerror="alert(1)"`（前导 `?` 是因为代码 `explode('?', $img)` 取第 2 段作 `$width_height`）。
3. 浏览器渲染 `<img src="" alt="" border="0" onerror="alert(1)">` 触发。

## PoC

```text
GET /phpwcms/image_zoom.php?show=P29uZXJyb3I9ImFsZXJ0KDEpIg==
```

等价 `base64_decode` 明文：`?onerror="alert(1)"`。

## 变体与关联

- 同文其它反射 XSS：[[web-generic-xss-jsonp-callback-html-content-type-reflected-xss]]、[[web-generic-xss-catfish-catfishajax-return-referer-check-reflected]]。
- 同类属性上下文注入：见 web/generic/xss 同层（属性逃逸/引号闭合类卡）。
- 边界：若输出被 `htmlspecialchars`（含引号）处理或 `strip_tags` 前引号被转义则失效；payload 可换 `onload`/`autofocus` 等。

## 检测与防御

- 修复：用 `htmlspecialchars($width_height, ENT_QUOTES)`；或用白名单只允许「数字x数字」再拼回属性；`strip_tags` 不能当输出编码。
- 检测：`show` 参数 base64 解码后含 `onerror`/`onload`/引号等异常；WAF 拦 base64 参数（补充）。
- 防御：CSP；响应 X-Content-Type-Options 等。
