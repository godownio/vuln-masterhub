---
id: web-generic-clickjacking-nginx-proxy-hide-header-dotdot-semicolon-tomcat
title: Nginx 去 X-Frame-Options 的 location /iframe_safe/ 被 /iframe_safe/..;/任意路径 绕过：Tomcat 把 ..; 归一化为父目录，任意页面可被 iframe 嵌入点击劫持
type: scenario
domain: web
path: web/generic/clickjacking
technique: nginx-proxy-hide-header-dotdot-semicolon-tomcat-clickjacking
tags:
- clickjacking
- x-frame-options
- nginx
- tomcat
- reverse-proxy
- path-normalization
- semicolon
- iframe
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1340
  verified_at: '2026-12-17T01:17:25+08:00'
  notes: V1340 已对照原文全文核对：location /iframe_safe/ 的 proxy_hide_header "X-Frame-Options" 配置、iframe /iframe_safe/..;/any_other_path、Tomcat 分号路径参数与 .. 归一化均与原文一致；dedup new 复核成立；原文未给受影响版本，未设置。未实机复现。
url: /docs/web/generic/clickjacking/web-generic-clickjacking-nginx-proxy-hide-header-dotdot-semicolon-tomcat/
draft: false
kb_aliases:
- X-Frame-Options 绕过
- proxy_hide_header 绕过
- iframe_safe ..;
- ..; 点击劫持
- nginx 去头路径绕过
---

## 一句话结论

Nginx 为某个路径删除 `X-Frame-Options`（如 `location /iframe_safe/ { proxy_hide_header "X-Frame-Options"; proxy_pass ...; }`）时，请求 `/iframe_safe/..;/any_other_path` 仍以 `/iframe_safe/` 为前缀命中该 location，于是 X-Frame-Options 被去掉；转发到 Tomcat 后，Tomcat 把 `;` 当路径参数剥离，`..;` 归一化成父目录 `..`，最终服务的是 `/any_other_path`——任意页面都失去 X-Frame-Options，可被 iframe 嵌入实施点击劫持。

## 原理

- 浏览器不对 `..;` 做路径规范化：URL 中的 `..;` 段不是标准父目录段，浏览器原样发送（原文：浏览器不会对其做规范化处理）。
- Nginx 的 `location /iframe_safe/` 是字面前缀匹配，`/iframe_safe/..;/any_other_path` 以 `/iframe_safe/` 开头，命中该 location，于是套用它内部的 `proxy_hide_header "X-Frame-Options"`，把后端响应中的 X-Frame-Options 去掉。
- 请求转发给 Tomcat 后，Tomcat 把 `;...` 视为路径参数并在映射前剥离，段 `..;` 去掉参数后成为 `..`，再按父目录归一化：`/iframe_safe/..;/any_other_path` → `/any_other_path`。
- 结果：Nginx 以为自己在为 `/iframe_safe/` 的响应去头，实际服务的是 Tomcat 的任意路径——原本只对 `/iframe_safe/` 删除 XFO 的例外（为的是让该组件能进 iframe），被扩大到 Tomcat 所有页面，点击劫持面覆盖全站。
- 该思路可推广到滥用反向代理对其他安全头（CORS、CSP 等）的添加/删除/修改规则。

## 触发条件

- Nginx 某个前缀 location 内做 header 修改（删除 X-Frame-Options 或添加 CORS/CSP 头等），且该 location 用前缀匹配。
- 后端为 Tomcat（或同样按分号路径参数 + `..` 归一化的容器）。
- 浏览器、代理对该 URL 的规范化存在差异（浏览器原样发送、Nginx 前缀匹配）。
- 目标页面没有其他防嵌入措施（如后端自身设置的 XFO 或 CSP frame-ancestors）。

## 利用步骤

1. 找到 Nginx 中带 `proxy_hide_header "X-Frame-Options";`（或其它安全头修改）的前缀 location 及其路径。
2. 构造 `<iframe src="http://proxy/iframe_safe/..;/target_path">` 测试目标路径能否被嵌入。
3. 确认响应中没有 X-Frame-Options 且返回的是目标路径内容。
4. 在攻击者页面透明覆盖该 iframe 进行 UI redress / 点击劫持。

## PoC

```nginx
location /iframe_safe/ {
    proxy_pass http://tomcat_server/iframe_safe/;
    proxy_hide_header "X-Frame-Options";
}
location / {
    proxy_pass http://tomcat_server/;
}
```

```html
<iframe src="http://nginx_with_tomcat/iframe_safe/..;/any_other_path"></iframe>
```

说明：仅用于授权测试；未对真实站点执行。

## 变体与关联

- 变体：同样手法可作用于其它按 location 施加的安全头修改（如给某路径添加 CORS 头、删 CSP）。
- 关联：[[web-java-component-tomcat-semicolon-path-param-access-bypass]]（Tomcat 分号路径参数归一化）；[[web-generic-xss-nginx-add-header-location-override-security-headers-lost]]（Nginx location 安全头继承丢失）；[[web-generic-clickjacking-transparent-iframe-ui-redress]]（点击劫持基础手法）。
- 边界：若 Nginx 用 `location = /iframe_safe/` 精确匹配、或对 URI 做 `..;` 归一化/拒绝 `;`，则此链不成立。

## 检测与防御

- 检测：请求 URI 含 `..;`、`;` 参数且前缀为受信 location；敏感页面被 iframe 嵌入且响应缺少 XFO。
- 防御：带 header 修改的 location 用精确匹配；在 Nginx 拒绝含 `;` 或 `..` 的路径（或先归一化再做 location 判断）；统一在应用/后端设置 `Content-Security-Policy: frame-ancestors` 等不依赖 Nginx 例外的防护。
