---
id: web-generic-xss-thinkphp-model-save-empty-validate-stored
title: ThinkPHP5 后台功能 input('post.') + Model allowField(true)->save() 未配置验证集：任意字段原样入库，后台列表回显触发存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: thinkphp-model-save-empty-validate-stored-xss
tags:
- php
- thinkphp
- xss
- stored-xss
- code-audit
- mass-assignment
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1220
  verified_at: '2026-12-14T05:59:30+08:00'
  notes: 已对照原文与 11 张图片核对：input post 整包参数、allowField(true)->save、validateData 验证集为空返回 true、PDO bindValue 仅防注入、后台列表原样回显与数据库存储一致；未搭建环境复现
url: /docs/web/generic/xss/web-generic-xss-thinkphp-model-save-empty-validate-stored/
draft: false
kb_aliases:
- TP5 Model save 不过滤
- validateData 未配置规则返回 true
- allowField(true) 存储型 XSS
- 后台 TAG 存储型 XSS
- ThinkPHP 后台功能整包入库
- 云优CMS 后台 XSS
---

## 一句话结论

审计 ThinkPHP5 系 CMS 后台功能时，若控制器用 `input('post.')` 取整包参数交给模型 `allowField(true)->save($param)`，而模型没有配置 `$validate` 验证规则，则 `validateData()` 直接返回 true、不做任何过滤，所有字段原样入库；后台列表模板又默认不转义普通变量，录入 `<script>` 后返回列表页即触发存储型 XSS。

## 原理

- **Source 是整包参数**：`$param = input('post.')`（无具体键名）返回全部 POST 参数数组，数组键即数据库字段名，列名与列值都可由提交者控制。
- **`allowField(true)` 不校验值**：`allowField(true)` 只按数据表字段过滤「列名是否存在」，不限制列值、也不做 HTML 过滤；它常被误当成安全措施。
- **`save()` 的验证依赖模型配置**：`save()` 内部先调用 `validateData($data)`；该方法取 `$this->validate` 作为规则，若模型未声明 `$validate`（或未在调用时传入规则），`$info` 为空直接 `return true`——即 Model 的 save 不会自动过滤/验证数据，验证与否完全取决于开发者是否配置。
- **入库只防注入不防 XSS**：`getQuery()->insert($this->data)` 最终经 PDO `bindValue` 绑定参数，只能防 SQL 注入；`<script>alert(1)</script>` 会作为普通字符串写入数据库。
- **回显未转义**：后台 TAG 管理列表模板直接输出字段（如 `<td>{$vo.tagname}</td>`），ThinkPHP 默认模板引擎对普通变量输出不做 HTML 实体转义，浏览器把库里的 `<script>` 当标签执行，形成后台存储型 XSS。
- **为什么审计价值高**：该模式在 TP5 CMS 后台功能中极常见（`input('post.')` + `allowField(true)->save()`），且「模型没写验证规则」时无任何提示；后台功能常被当作低危，但可组合 CSRF/越权/弱口令让管理员触发。

## 触发条件

- 能进入后台（弱口令、越权、CSRF 组合等）并访问存在整包入库的功能点；或能借助 CSRF 让已登录管理员提交。
- 控制器用 `input('post.')` / `request()->post()` 取整包参数直接交给 Model `save()`。
- 模型未配置 `$validate` 验证规则（或规则未覆盖目标字段）。
- 后台列表/详情模板原样输出该字段（无 `htmlspecialchars`/自动转义）。

## 利用步骤

1. 按 TP5 路由规则「目录/文件/方法」定位功能点方法（如 `admin/tagurl/addtagurl`），确认 `isAjax()` 分支与 `input('post.')` 整包入库。
2. 跟进模型 `insert*`/`save` 方法与 `validateData`，确认 `$this->validate` 为空（验证集未配置）。
3. 确认列表模板对目标字段原样输出。
4. 在表单字段填入 `<script>alert(1)</script>` 提交（Ajax 请求需带 `X-Requested-With: XMLHttpRequest`）。
5. 返回列表页即触发；持久化载荷可改为窃取 Cookie/后台 CSRF token 的脚本。

## PoC

```http
POST /index.php?s=/admin/tagurl/addtagurl HTTP/1.1
Host: target
X-Requested-With: XMLHttpRequest
Content-Type: application/x-www-form-urlencoded

tagname=<script>alert(1)</script>&tagurl=test&seo_title=test&seo_keywords=test&seo_description=test
```

入库后 `select * from yunu_tagurl` 可见 `tagname` 原样保存；返回 TAG 管理列表页弹窗，页面源码中出现 `<td align="center"><script>alert(1)</script></td>`。

## 变体与关联

- 前台整包 PUT 参数 + `Db::name()->insert()` 的存储型 XSS 见 [[web-generic-xss-thinkphp-api-put-whole-array-insert-stored-guestbook]]（同为 TP5 整包入库不设列白名单，入口与 API 不同）。
- 后台内容发布仅部分字段 `htmlspecialchars` 的存储型 XSS 见 [[web-generic-xss-thinkphp-cms-admin-item-fields-partial-htmlspecialchars-stored]]（输出编码不一致视角）。
- `allowField(true)->save(input(...))` 也常导致未授权批量改字段，见 [[web-generic-auth-thinkphp-trait-controller-noauth-crud-ajax-param]]。
- 同 CMS 的数据库备份按 `date('Ymd-His', REQUEST_TIME)` 命名、存于 Web 目录可爆破下载的问题已被 [[web-generic-file-inclusion-kyxscms-backup-timestamp-name-bruteforce-download]] 覆盖（同手法不同 CMS），本文未重复建卡。

## 检测与防御

- 模型显式配置 `$validate` 验证规则，或控制器用 `validate()` 校验；不要依赖 `allowField` 做安全过滤。
- 入库与输出至少一端做 HTML 实体编码：模板输出统一转义（TP5 模板 `{$vo.tagname|htmlspecialchars}` 或全局自动转义）。
- 后台功能加 CSRF Token、权限校验与 CSP，降低存储型 XSS 的触发与利用面。
- 审计：搜索 `input('post.')`/`request()->post()` 与 `allowField(true)->save(` 组合，检查模型 `$validate` 是否为空、模板是否转义。
