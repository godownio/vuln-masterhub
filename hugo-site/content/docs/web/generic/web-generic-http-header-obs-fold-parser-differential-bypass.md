---
id: web-generic-http-header-obs-fold-parser-differential-bypass
title: 前后端请求头解析差异绕过：obs-fold 续行在 PHP 侧成独立头、Node/Flask 侧并入前值，穿透头部关键字校验
type: scenario
domain: web
path: web/generic
technique: http-header-obs-fold-parser-differential
tags:
- web
- http
- header
- parser-differential
- obs-fold
- waf-bypass
- php
- nodejs
- flask
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1157
  verified_at: '2026-12-13T13:05:29+08:00'
  notes: 已对照原文全文核对，无图片；PHP/Flask/Express 三侧解析差异与利用请求均与原文一致；原文未附抓包或运行截图，卡片保留按部署验证的边界说明，confidence medium 合理
url: /docs/web/generic/web-generic-http-header-obs-fold-parser-differential-bypass/
draft: false
kb_aliases:
- 请求头解析差异
- obs-fold 绕过
- HTTP 头折叠
- 续行请求头
- getallheaders 独立头
- Express req.headers 合并
- Werkzeug 头合并
- 头部关键字过滤绕过
---

## 一句话结论

前后端使用不同请求头解析实现时，同一段以空格开头的 obs-fold 续行会在两侧得到不同结果：逐行解析的实现（如 PHP `getallheaders()` 在部分 SAPI 下）把它当作独立的头 ` true: y`，而 Node/Express 与 Flask/Werkzeug 会按折行规则把它并入前一个头的值 `admin: x true: y`；攻击者因此可用一个“前端看是 x、后端看含 true”的同名头，绕过基于头值关键字的前置校验，触发后端仅凭 `includes('true')` 放行的敏感逻辑。

## 原理

- RFC 7230 允许（但建议服务端拒绝）obsolete line folding（obs-fold）：头字段值可以继续到下一行，下一行以空格（SP）或水平制表符（HT）开头，属于上一个头的续行。
- 不同解析器的处理彼此不兼容：
  - **PHP `getallheaders()`**：原文 lab 中直接读取原始请求头并按行拆键值，`admin: x` 与下一行 ` true: y` 被解析为两个独立字段（`admin`、` true`），后者的前导空格保留在键名里。
  - **Flask/Werkzeug**：解析时规范化字段名（首字母大写），把以空格开头的续行并入前一个头的值，得到 `Admin: x true: y`。
  - **Node/Express**：同样把续行并入前一个头，字段名统一转小写，得到 `admin: x true: y`（`req.headers`）。
- 利用点在于“校验方”和“使用方”不是同一个解析结果：
  - 前端 PHP 校验逻辑：`isset($headers['admin']) && strpos(strtolower($headers['admin']), 'true') !== false` 时拒绝。它看到的 `admin` 值是 `x`，不含 `true`，于是放行并转发请求。
  - 后端 Node 逻辑：`req.headers.admin.includes('true')` 时返回敏感数据。它看到的 `admin` 值是 `x true: y`，包含 `true`，于是命中敏感分支。
- 为什么成立：安全校验建立在“头字段”的语义上，但请求头在线路上不是自描述的键值对，而是按各实现的行解析规则还原；当两侧对“续行属于谁”的判断不一致时，同一请求在两侧就是两份不同的输入，过滤器的判断无法传递到真正使用该值的地方。

## 触发条件

- 系统跨越两种请求头解析实现（如 PHP 前置校验 + Node/Express 或 Flask 后端），且中间层允许带 obs-fold 续行的请求通过。
- 前置校验对某个头字段值做关键字/黑名单匹配并据此拦截，而后端对同名头做包含匹配、正则或其它会命中续行内容的条件。
- 前端把续行当作独立头（或忽略），后端把续行并入前值；方向反过来（前端合并、后端独立）同样可构造等价绕过。
- 请求经过的代理/服务器未直接拒绝 obs-fold（部分现代实现会 400 或按自己的规则重新折行，见边界）。

## 利用步骤

1. 识别技术栈与校验位置：前置过滤（PHP/PHP-FPM 或其他语言）与业务后端（Node/Express、Flask 等）是否不同；确认目标头名与后端判定条件（如 `includes('true')`）。
2. 构造折行请求：先写 `admin: x`，下一行以空格开头写 ` true: y`，使前端解析出的 `admin` 值不含关键字、后端合并后的值含关键字。
3. 发送并观察：前端放行后，后端应返回敏感内容；若后端未合并，调整续行内容或改用以 Tab 开头的续行再试。
4. 按后端真正的匹配条件微调续行值（关键字、大小写、片段），保持前端视角的值“干净”。
5. 记录实际两侧解析结果，确认差异方向，再用于其它头名（如角色、租户、调试开关等）。

## PoC

请求（原文 lab）：

```http
GET / HTTP/1.1
Host: example.com
admin: x
 true: y
```

前端 PHP 校验（看到 `admin=x`，放行）：

```php
<?php
$headers = getallheaders();
if (isset($headers['admin']) && strpos(strtolower($headers['admin']), 'true') !== false) {
    echo json_encode(['error' => 'Unauthorized access']);
    exit;
}
// 通过检测后携带 headers 转发到后端
```

后端 Node/Express 判定（看到 `admin="x true: y"`，返回敏感数据）：

```javascript
if (req.headers.admin.includes('true')) {
  res.send(flag);
} else {
  res.send('try hard');
}
```

## 变体与关联

- 变体：续行用 Tab（`\t`）开头；头名大小写差异（PHP 保留原样、Werkzeug 首字母大写、Node 全小写）也可制造“同名不同键”，配合多值/重复头放大差异。
- 变体：方向反转——前置层合并续行、后端把续行当独立头时，可让前置层看到危险值而实际后端使用干净值，或反之。
- 关联：[[web-generic-host-header-validation-bypass-ambiguity]]（重复/缩进 Host 等同类请求头歧义）；[[web-generic-json-duplicate-key-big-number-parser-differential]]（同一思路的 JSON 解析器差异）；`web/generic/http-smuggling` 目录下 CL/TE 差异卡（同属解析不一致，但目标是队列失步而非头部校验）。
- 边界：RFC 7230 要求服务端拒绝或替换 obs-fold，Node 等实现的严格模式、多数反代与新版本服务器会直接 400；PHP-FPM/Apache 等部署可能由 Web 服务器先行展开折行，使前端校验也能看到续行内容，从而失效。实际利用前必须按目标部署验证两侧解析结果；若前后端使用同一解析库则差异不存在。

## 检测与防御

- 检测：请求头中出现以空格/Tab 开头的续行、头名前后带空白；同一请求经前置与后端记录的头值不一致；响应异常返回敏感内容而访问日志中的头值看似 benign。
- 防御：在边缘统一拒绝含 obs-fold 的请求（返回 400），不要依赖各语言默认解析；请求头只解析一次并以同一份规范化结果做校验和业务判断；用严格白名单比较头值而非关键字包含匹配；升级支持严格解析的服务器/框架版本。
- 加固：敏感分支不依赖单一头字段的字符串包含判断，叠加身份认证与签名；对前后端技术栈混用的网关做解析一致性测试；记录并告警头名中的非法空白字符。
