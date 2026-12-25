---
id: web-generic-xss-error-page-method-parameter-name-reflect
title: 错误页原样回显可控方法名/请求参数名：Spring UnsatisfiedServletRequestParameterException 等触发反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: error-page-method-parameter-name-reflect
tags:
- xss
- reflected
- java
- spring
- error-page
- exception
- parameter
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V915
  verified_at: '2026-11-17T17:37:36+08:00'
  notes: 已对照原文与图片01/02核对：.do?method=<img src=1 onerror=alert(1)> 回显触发与图01一致；loginController.do?<img src=1 onerror=alert('test')> 触发Spring UnsatisfiedServletRequestParameterException并回显参数名与图02一致(已把PoC中alert(1)按截图改为alert('test'))。与HYBBS错误页卡为不同产品/参数，紧耦合为变体，dedup报告无duplicate。未验证点：未实机复现
url: /docs/web/generic/xss/web-generic-xss-error-page-method-parameter-name-reflect/
draft: false
kb_aliases:
- 报错回显 XSS
- 方法名反射 XSS
- 请求参数名回显 XSS
- UnsatisfiedServletRequestParameterException XSS
- .do 方法不存在 XSS
---

## 一句话结论

很多 Web 框架在请求无法匹配到方法/参数条件时，会把攻击者可控的「方法名」或「请求参数名」原样拼进错误消息并输出到 HTML 错误页；业务参数过滤通常很严，但错误处理路径没有转义，于是 `?<img src=1 onerror=alert(1)>` 这类裸参数名或 `method=<img ...>` 就能在错误页触发反射型 XSS。

## 原理

- **错误消息里混入了请求标识符**：Spring MVC 的 `@RequestMapping(params="home")` 条件不满足时抛出 `UnsatisfiedServletRequestParameterException`，其消息为 `Parameter conditions "home" not met for actual request parameters: [<参数名列表>]`，参数名列表来自 `request.getParameterMap().keySet()`；老式 `.do` 调度器在方法名不存在时也会回显方法名。
- **参数「名」也可以是 payload**：HTTP 查询串允许只有键没有值的组件（如 `?<img src=1 onerror=alert(1)>`），服务端会把它解析为一个参数名、值为空串。攻击者不需要控制参数值，只需把 HTML 标签放进参数名，就能绕过只检查参数值的 XSS 过滤器。
- **输出点未编码**：错误页/异常处理器把消息直接写入 HTML（自定义错误页、旧框架默认页、调试页），`<`、`>`、引号原样输出，浏览器把 `<img onerror>` 当标签解析执行。三要素齐备即成立：可控标识符进入错误消息、消息以 HTML 渲染、无输出编码。
- **为什么值得单独测**：业务输入往往有成熟过滤与 WAF，错误处理属于「冷路径」，常被忽视；且错误页通常不需要登录、也不在业务参数过滤器的覆盖范围内。
- **失败面**：若错误页用 Thymeleaf/JSP 的转义输出，或返回 `application/json` 且浏览器不嗅探，则载荷只以文本显示；此时可尝试 `Accept: text/html`、切换错误页路由或寻找其他 JSONP/HTML 出口。

## 触发条件

- 目标使用按参数名/方法名分发的框架（Spring MVC 参数条件、老式 `.do`/`.action` 调度、自定义 MVC），且错误消息包含请求中的标识符。
- 错误页以 `text/html` 返回且未做 HTML 实体编码；无严格 CSP 阻止内联事件处理器。
- 请求参数名（或方法名）在到达错误处理前没有被过滤——参数名通常不在常规 XSS 过滤器检查范围内。

## 利用步骤

1. 枚举采用 `.do`/`.action` 分发的接口，观察正常响应中的方法名、错误消息格式（如 JSON 的 `msg`、HTML 错误页文本）。
2. 把方法名替换为 HTML payload：`/xxx.do?method=<img src=1 onerror=alert(1)>`；或直接构造裸参数名：`/loginController.do?<img src=1 onerror=alert(1)>`。
3. 查看响应：若错误页出现原样标签且弹窗执行，即确认。
4. 若响应为 JSON，尝试 `Accept: text/html`、更换错误页路径，或检查前端是否把 `msg` 字段用 `innerHTML` 渲染（JSON 型 DOM XSS）。
5. 利用：替换为窃取 `document.cookie`、发起后台操作或钓鱼的 payload；反射型需诱导已登录用户访问。

## PoC

裸参数名触发 Spring 参数条件异常：

```http
GET /abs_base_web/loginController.do?<img%20src=1%20onerror=alert('test')> HTTP/1.1
Host: target
```

错误页回显（示意）：

```html
错误异常: UnsatisfiedServletRequestParameterException
Parameter conditions "home" not met for actual request parameters: <img src=1 onerror=alert('test')>
```

方法名回显型（旧式 `.do` 调度）：

```http
GET /cmp/xxx.do?method=<img%20src=1%20onerror=alert(1)> HTTP/1.1
Host: target
```

若页面把方法名写入 HTML 正文，浏览器解析 `img` 标签并执行 `onerror`。

## 变体与关联

- 变体（路由/方法不存在回显）：PHP 框架把不存在的控制器/方法名拼进错误页，如 [[web-generic-xss-hybbs-s-param-error-page-reflected]]。
- 变体（异常消息拼接业务内容）：XSS 过滤器抛异常时把原始参数拼进 `BusinessException`，如 [[web-generic-xss-xsswrapper-businessexception-content-reflect]]。
- 变体（SQL 报错回显）：数据库错误消息把查询片段带回页面，如 [[web-generic-xss-sql-error-message-query-reflection]]。
- 变体（错误日志存储型）：报错内容先落日志，管理员查看日志页时触发，如 [[web-generic-xss-finecms-errorlog-stored-xss]]。
- 边界：转义良好的错误页不成立；仅 JSON 响应时需结合前端 `innerHTML`/JSONP 才能执行；现代 Spring Boot Whitelabel 页默认转义，多见于旧版或自定义错误页。

## 检测与防御

- 检测：对 `.do`/`.action` 端点做参数名 fuzz，观察错误页是否原样回显；关注错误消息模板中是否包含 `method`、`request.getParameterMap()`、异常 `getMessage()` 等拼接点。
- 防御：统一错误页只返回泛化提示与错误码，不包含请求参数名/方法名/异常详情；对错误页输出做 HTML 实体编码；为错误页设置 `Content-Type: text/html; charset=utf-8` 与 CSP；WAF 同时检查参数名（而不仅是参数值）。
- 加固：生产环境关闭调试/堆栈输出；对 `UnsatisfiedServletRequestParameterException` 等框架异常使用自定义 `HandlerExceptionResolver` 包装。
