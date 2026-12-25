---
id: web-generic-auth-rest-api-sequential-id-enumeration-todo
title: 前端 JS 暴露未授权 REST API：/api/todos/<id>/ 按自增数字遍历读取全部待办对象（IDOR 枚举）
type: scenario
domain: web
path: web/generic/auth
technique: rest-api-sequential-id-enumeration-todo-idor
tags:
- web
- idor
- api
- enumeration
- rest
- authz
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1357
  verified_at: '2026-12-17T10:54:28+08:00'
  notes: 已对照原文全文与 17 张截图核对：/todolist/<id>/ 页面源码的 /static/lists/js/lists.js、todoURL='/api/todos/'+todoID+'/' 的 GET/PUT 用法、/api/todos/42/ 返回 JSON 字段、1..1000 遍历与脚本思路均与原文/截图一致；PoC 以通用 flag 匹配替代原文的 flag 前缀（正文已注明）。原文未给受影响版本区间，affected_versions 保持省略；CVE 无；domain=web 与 path 首段一致；无比赛名/题目名/来源 URL/文章 ID；未在本机复跑。
url: /docs/web/generic/auth/web-generic-auth-rest-api-sequential-id-enumeration-todo/
draft: false
kb_aliases:
- API id 遍历
- todos API 枚举
- REST 接口自增 id 枚举
- 未授权 API 遍历
- lists.js 发现 API
- 数字主键遍历
---

## 一句话结论

待办站点页面 `/todolist/<id>/` 的页面源码引用了自定义脚本 `/static/lists/js/lists.js`，里面直接写着 REST 端点规则 `todoURL = '/api/todos/' + todoID + '/'`（GET 读 JSON、PUT 回写）；该接口只按数字 id 查对象、不校验请求者身份/归属，id 又是从 1 开始的自增整数，于是用 Burp Intruder 或脚本把 `/api/todos/1/` … `/api/todos/1000/`（或 HTML 页 `/todolist/<id>/`）遍历一遍，就能读到全部对象并找到含敏感信息的那一条。

## 原理

- **前端 JS 泄露 API 契约**：页面源码（`view-source:`）能看到 `/static/lists/js/lists.js`；脚本里拼接 `var todoURL = '/api/todos/' + todoID + '/'`，先 `$.getJSON(todoURL)` 取对象 JSON，再用 `$.ajax({type:'PUT'})` 把修改后的 JSON 写回——等于公开了「资源路径 = /api/todos/<数字 id>/」和读写方法。
- **接口缺越权校验**：`GET /api/todos/<id>/` 仅凭 id 返回该待办对象（`id`、`todolist`、`description`、`created_at`、`is_finished`、`finished_at` 等字段），不检查当前用户是否拥有该对象（或本就不需要登录）。
- **自增 id 可枚举**：新建待办后跳转到 `/todolist/1000/`，页面与 API 用同一数字 id，范围有限（1..1000），顺序遍历即可覆盖所有对象。
- **为什么成立**：自增主键 + 无归属校验 + 路径公开 = 水平越权/信息遍历；PUT 同样无校验时还能篡改他人对象（如把 is_finished 等字段改掉）。
- **原文过程**：随手输入内容后被重定向到 `/todolist/1000/`；看源码发现 `lists.js`；访问 `/api/todos/42/` 返回 JSON（`{"id":42,"todolist":42,"description":"...","is_finished":false,...}`）；遍历 id 后在某个 todolist 中得到 flag（截图显示 "1 open" 条目下的结果）。

## 触发条件

- 存在按数字 id 访问的资源读取接口（/api/xxx/<id>/），服务端不校验身份/归属（IDOR/BOLA）。
- 前端 JS/HTML 能直接看到接口路径与 id 用法。
- id 连续自增或范围可估计（页面出现 1000 上限等提示）。

## 利用步骤

1. 访问站点，提交一条待办，注意重定向的 URL（`/todolist/1000/`）。
2. 查看页面源码，找到自定义脚本 `/static/lists/js/lists.js`，读出 `todoURL = '/api/todos/' + todoID + '/'` 与 GET/PUT 用法。
3. 直接请求 `GET /api/todos/42/` 验证未授权 JSON 输出。
4. 用 Burp Intruder（数字 payload 1→1000）或脚本遍历 `/api/todos/<id>/`（或 `/todolist/<id>/`），筛选含敏感内容的响应。
5. 如需修改，按 `lists.js` 的格式 `PUT /api/todos/<id>/` + JSON 写回（同样无鉴权时构成写越权）。

## PoC

```python
import requests, re
url = 'http://target/todolist/'

for i in range(1, 1001):
    print('Requesting ' + url + str(i))
    response = requests.get(url + str(i))
    stripped = re.sub('<[^<]+?>', '', response.text)
    if 'flag' in stripped.lower():   # 原文按自己的 flag 前缀匹配
        print(stripped.strip())
        break
```

```text
$ curl http://target/api/todos/42/
{"id":42,"todolist":42,"description":"...","created_at":null,"is_finished":false,"finished_at":null}
```

## 变体与关联

- 同类「自增 id/顺序枚举越权」：[[web-generic-auth-bola-mechanic-report-sequential-id]]、[[web-generic-auth-form-field-id-idor-pii-enumeration]]、[[web-generic-auth-detail-key-and-teamid-idor-enumeration]]、[[web-generic-auth-bathroom-booking-loginid-idor]]。
- 变体：遍历 HTML 页 `/todolist/<id>/` 或 JSON API `/api/todos/<id>/` 皆可；若 PUT 也不校验，可对任意 id 做写越权（改 is_finished 等）。
- 边界：接口有鉴权/归属校验、id 为不可猜测的 UUID、或对请求限速时该链不成立或成本上升。

## 检测与防御

- 服务端对每个对象读取做所有权/权限校验（BOLA 防护），不能只按 id 查库返回。
- 用不可枚举标识（UUID）替代自增 id（仅缓解，不能替代鉴权）；对 API 做速率限制与异常枚举告警。
- 检测：短时间内同一接口对连续 id 的大量 200 响应；同一会话请求他人资源。
