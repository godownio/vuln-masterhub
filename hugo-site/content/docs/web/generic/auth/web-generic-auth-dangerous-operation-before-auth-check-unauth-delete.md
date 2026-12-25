---
id: web-generic-auth-dangerous-operation-before-auth-check-unauth-delete
title: 后台控制器把删除等危险操作放在鉴权代码之前：未登录请求先执行 unlink，随后才被 302 到登录页
type: scenario
domain: web
path: web/generic/auth
technique: dangerous-operation-before-auth-check-unauth-delete
tags:
- web
- auth
- access-control
- order-of-check
- delete
- php
- cms
- unauth
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1235
  verified_at: '2026-12-14T08:37:21+08:00'
  notes: 已对照原文与10张图片核对；post.php 的 unlink 在 head.php 鉴权之前、未登录 state=delete&apply=delete&ids=w2cmyh 返回302且dat已删除与图3一致；ids 拼路径 ../ 可穿越为原文未实测的推断
url: /docs/web/generic/auth/web-generic-auth-dangerous-operation-before-auth-check-unauth-delete/
draft: false
kb_aliases:
- 鉴权顺序错误
- 认证检查在操作之后
- 未授权删除
- head.php 鉴权滞后
- 危险操作先于鉴权
---

## 一句话结论

后台控制器把 `unlink()` 等危险操作放在文件末尾的 `require 'head.php'`（cookie 鉴权）之前，未登录请求会先完成删除、再被 302 重定向到登录页；攻击者用 `?state=delete&apply=delete&ids=<id>` 即可在未认证状态下删除文章数据文件，302 响应不会撤销已经发生的副作用。

## 原理

- **鉴权代码位置滞后**：`post.php` 顶部处理请求（`load_posts()`、`delete_post()`），鉴权逻辑在文件后半段的 `require 'head.php'` 里——`head.php` 检查 `mc_token` cookie 是否等于 `md5(用户名_密码)`，不匹配则 `Header("Location:index.php"); exit;`。
- **先执行后拦截**：PHP 顺序执行，删除分支 `unlink('../mc-files/posts/data/'.$id.'.dat')` 在 `require head.php` 之前就已执行；随后鉴权失败返回 302，但文件已被删除。开发者以"最终响应是 302"误判操作被阻止。
- **参数可控**：`$state` 来自 `$_GET['state']`（等于 `delete` 时进入删除分支）；`$id` 来自 `$_GET['ids']`（逗号分隔）或 `$_GET['delete']`，直接拼进路径，`../` 可穿越（受 `.dat` 后缀约束）。
- **危害**：未授权删除文章/页面数据文件；结合 `ids` 批量与 `../` 可定向删除数据目录内的 `.dat` 文件，造成内容丢失。同类"危险操作在前"的写法若换成写入/更新，危害更大。

## 触发条件

- 后台控制器在鉴权 `require`/中间件之前就执行了 `unlink`、`file_put_contents`、数据库更新等状态变更操作。
- 操作参数（id、state、ids）来自请求且未鉴权即可达。
- 鉴权失败只做跳转（302/exit），不检查操作是否已执行。

## 利用步骤

1. 审计后台控制器：从文件头向下读，记录 `unlink`/写文件/更新数据库等状态变更点，以及鉴权代码（`head.php`、中间件、`require login`）的位置。
2. 若状态变更点在鉴权之前，直接构造未认证请求：`GET /minicms/mc-admin/post.php?state=delete&apply=delete&ids=<文章id>`。
3. 观察响应：可能是 302 到登录页（或包含 Notice），但目标数据文件已消失，前台对应文章无法访问。
4. 用 `../` 与 `ids` 批量枚举，扩大删除范围（受拼接后缀限制）。
5. 若同类写法出现在写文件/改配置分支，可进一步尝试未授权写入。

## PoC

```http
GET /minicms/mc-admin/post.php?state=delete&apply=delete&ids=w2cmyh HTTP/1.1
Host: 127.0.0.1
Connection: close
```

原文响应为 `302 Found`（`Location: post.php?done=true&state=delete`），但 `mc-files/posts/data/` 下对应 `.dat` 文件已被删除。

## 变体与关联

- 同类"检查与使用分离"：鉴权用后缀/前缀匹配、鉴权只在页面渲染前执行、API 先落库再校验权限。
- 其他未授权文件操作：文件管理接口未授权上传/读取/删除（[[web-generic-file-upload-unauth-file-management-upload-read-delete]]）。
- 边界：控制器在分发前统一鉴权（前端控制器/中间件）时本链不成立；只读操作放在鉴权前不产生此问题。

## 检测与防御

- **修复**：把鉴权前置到控制器入口（或统一中间件），鉴权通过后再分发业务；任何 `unlink`/写入前先校验会话与对象权限。
- **编码规范**：危险函数调用点必须能追溯到同函数内更早的鉴权检查；禁止在 `require head.php` 之前处理状态变更。
- **检测**：审计未认证请求的 302 响应是否伴随数据变化；监控 `state=delete`、`ids=`、`apply=delete` 等参数在未登录会话中的出现；对 `.dat` 等数据文件的删除做审计日志与告警。
