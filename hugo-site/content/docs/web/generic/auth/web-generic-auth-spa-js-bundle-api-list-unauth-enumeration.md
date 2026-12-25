---
id: web-generic-auth-spa-js-bundle-api-list-unauth-enumeration
title: 后台 SPA 打包 JS（backend.js）一股脑加载暴露全部 API 清单：正则提取接口链接 + 脚本遍历找缺权限校验的未授权接口，再挖信息泄露 / text/html XSS / SQL 注入
type: scenario
domain: web
path: web/generic/auth
technique: spa-js-bundle-api-list-unauth-enumeration
tags:
- web
- authz
- api
- javascript
- spa
- source-disclosure
- enumeration
- unauthorized-access
- information-disclosure
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1523
  verified_at: '2026-12-22T10:21:55+08:00'
  notes: 已对照原文核对：SPA 打包 JS（backend.js）未登录即加载暴露全部后台 API、正则提取接口清单后脚本遍历找缺权限校验的未授权接口、再挖信息泄露/text/html XSS/SQLi，以及 Source Map 未删时搜索 $http/get/post/request 定位 API，机制与原文一致；原文未给产品/版本，未设 affected_versions；Vue/React/Angular 开源框架名保留；图片外链未本地化
url: /docs/web/generic/auth/web-generic-auth-spa-js-bundle-api-list-unauth-enumeration/
draft: false
kb_aliases:
- 现代前端框架 信息泄露
- backend.js 暴露 API 清单
- 打包 JS 泄露全部后台接口
- 正则提取 API 遍历未授权
- SPA 后台 未授权接口枚举
- 前端打包 按需加载缺失
- 前端源码搜索 $http get post request
---

## 一句话结论

现代前端框架（Vue/React/Angular 等 SPA）后台把全部业务 JS 打成一个/几个 bundle（原文为 `backend.js`）并在未登录时就全部加载，其中写有所有后台操作的 API 路径；即使没有测试账号，只要打开 DevTools 的 Sources 拿到 JS，用正则提取全部 API 链接并用脚本逐个遍历，就能找出后端漏做权限校验的接口，进而拿到产品信息泄露、`Content-Type: text/html` 导致的 XSS、按接口构造参数发现的 SQL 注入等。

## 原理

- **SPA 打包把 API 清单写进前端**：Webpack/Grunt/Gulp 等构建工具若不特别配置，会把所有业务模块的 JS 打包在一起，API 路径（URL 字符串）随之进入 bundle。管理后台入口即使只有一个登录按钮（原文为 OpenID 权限验证），`backend.js` 也已在未登录时被加载，任何人都能读到。
- **为什么现代框架反而更暴露**：不用前端框架时可以按权限按需加载 JS 文件；很多 SPA 站点却一股脑把全部 JS 都加载，不管当前用户角色，于是「后台全部操作的 API」对匿名访问者可见。前端框架默认转义只解决 XSS，解决不了这种配置层面的暴露。
- **后端权限只做在前端/漏做**：菜单、按钮可以被权限隐藏，但接口本身若没有服务端权限校验（或只校验登录），直接按 API 路径请求就返回数据。原文案例中「试了几个提示无权访问」，但用正则提取全部 API 链接、写脚本遍历后，发现有部分 API 没有权限校验。
- **Source Map 是放大器**：若打包时没有删除 Source Map，浏览器 DevTools 可直接看原始源码；在源码里全局搜索发送网络请求的函数（`$http`、`get()`、`post()`、`request()` 等）即可快速定位内部 API。
- **从 API 到危害**：未授权 API 逐一看响应——返回业务数据即信息泄露（原文为产品信息）；响应 `Content-Type` 为 `text/html` 时可构造 XSS；按接口参数构造输入可发现 SQL 注入等。

## 触发条件

- 目标为 SPA/前后端分离的管理后台，前端打包产物公开可访问。
- 打包配置把全部业务 JS 一起加载（未按权限按需加载），JS 中保留了 API 路径字符串。
- 后端部分接口权限校验缺失（未做功能级鉴权），或只在前端隐藏菜单。
- （可选）生产环境未删除 Source Map，可还原源码进一步搜索 API。

## 利用步骤

1. 打开目标管理后台，Chrome DevTools → Sources，查看加载的 JS 文件（原文发现 `backend.js`），确认其中包含后台操作的 API 路径。
2. 用正则从 JS 中提取全部 API 链接（如引号内的 `/api/...` 路径、`url:` 配置等），整理成清单。
3. 写脚本对清单逐个发起请求（未登录/无 Cookie 状态），记录状态码与响应体，筛出没有权限校验、直接返回数据的接口。
4. 对未授权接口逐个分析：读取业务数据（信息泄露）；查看响应 `Content-Type` 是否为 `text/html` 以尝试 XSS；按接口参数构造输入尝试 SQL 注入等。
5. 若 Source Map 未删除，用 DevTools 直接看源码，或在源码中搜索 `$http`/`get()`/`post()`/`request()` 补齐 API 清单。

## PoC

原文未给出具体 payload 与请求文本（以截图展示 DevTools、API 返回、XSS、SQLi），可复用的最小流程示意：

```
# 1) 从 bundle JS 中提取 API 路径（示意正则）
grep -oE '"/[a-zA-Z0-9_/-]+"' backend.js | sort -u > api.txt

# 2) 对提取出的路径逐个无 Cookie 请求，筛出未授权接口
while read u; do
  echo "$(curl -s -o /dev/null -w '%{http_code}' "https://<target>$u") $u"
done < api.txt
```

## 变体与关联

- Source Map 未删除时还原源码再搜接口：见 `pentest-recon-sourcemap-leak-frontend-source-restore-api-discovery`；webpack 配置模块泄露后台地址：见 `pentest-recon-webpack-bundle-config-js-admin-path-leak`。
- 前端接口发现 + Burp Intruder 字典枚举 + HAE 高亮 PII：见 `web-generic-auth-js-api-discovery-unauth-pii-mass-export`。
- 打包器线索：Grunt/Gulp/Webpack；全局搜索 `$http`、`get()`、`post()`、`request()`。

## 检测与防御

- 生产环境删除 Source Map；前端打包按需加载（按权限/路由拆包），不要把全部业务 JS 一股脑加载；既有用户界面又有后台管理界面的应用不要做成一个 SPA。
- 所有 RESTful 接口在服务端做权限验证（原文建议使用 JWT）；不依赖前端菜单隐藏做权限控制。
- 检测：匿名请求 JS 中暴露的后台 API；对未授权访问敏感接口做告警与限流。

## 局限

- 原文为经验分享，未给出具体系统、API 列表与请求/响应文本；图片（DevTools、API 返回、XSS、SQLi 截图）为外链未本地化，未能核对。
- 原文未给出产品/版本信息，未写 affected_versions。
