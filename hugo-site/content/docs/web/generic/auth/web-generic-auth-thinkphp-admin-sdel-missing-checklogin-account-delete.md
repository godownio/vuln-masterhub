---
id: web-generic-auth-thinkphp-admin-sdel-missing-checklogin-account-delete
title: ThinkPHP 后台控制器 Super::sdel() 漏调 checklogin()：未登录可遍历 uid 删除任意管理员账号
type: scenario
domain: web
path: web/generic/auth
technique: admin-controller-action-missing-checklogin-unauth-account-delete
tags:
- php
- thinkphp
- auth
- missing-auth
- unauth-delete
- admin
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1366
  verified_at: '2026-12-18T15:56:29+08:00'
  notes: 已对照原文全文与 9 张图片核对：SuperController.class.php sdel() 源码（第 161-172 行，$uid=I('get.uid'); where('uid='.$uid)->delete(); 成功后 success("成功删除管理员！")）与原文一致；未调用 checklogin() 而其他方法（图 05 OrderController::oconcent()）有调用、未登录 Burp 请求 GET /index.php/Admin/Super/sdel/uid/670.html Cookie PHPSESSID=test 返回「成功删除管理员！」（图 08）且 MySQL 日志 DELETE FROM wp_userinfo WHERE (uid=670)（图 08）均与原文一致；uid 可遍历结论与原文「实战中遍历该id即可」一致。dedup 复核：与既有 ThinkPHP 后台未授权类卡仅 related，无同链重复。无来源 URL/作者/比赛名，domain=web 与 path=web/generic/auth 首段一致，无 affected_versions 声明。
url: /docs/web/generic/auth/web-generic-auth-thinkphp-admin-sdel-missing-checklogin-account-delete/
draft: false
kb_aliases:
- 漏调 checklogin
- 未授权删除管理员
- SuperController sdel
- 任意账号删除
- ThinkPHP 后台方法漏鉴权
---

## 一句话结论

ThinkPHP 后台 `Admin` 模块的 `SuperController` 不统一做权限判断，而是约定每个动作方法里手写 `A('Admin/User')->checklogin()` 检查登录态；`sdel()`（删除管理员）漏掉了这一行，于是未登录请求 `GET /index.php/Admin/Super/sdel/uid/<uid>.html` 即可执行 `wp_userinfo` 的 DELETE，遍历 uid 删除任意管理员账号（原文实测 uid=670 返回「成功删除管理员！」）。

## 原理

- **鉴权约定靠人工**：`SuperController` 不在构造器/基类统一校验登录态，而是每个方法第一句写 `A('Admin/User')->checklogin()`（如 `OrderController::oconcent()` 就写了）。遗漏一处即整条接口无鉴权。
- **sdel() 实现**：`$uid = I('get.uid'); $result = $user->where('uid='.$uid)->delete(); if($result!==FALSE){ $this->success("成功删除管理员！",U("Super/slist")); }`——参数直达 DELETE 的 where，且没有 `checklogin()`。
- **uid 可遍历**：DELETE 影响行数非 FALSE 就返回成功，`/sdel/uid/<数字>.html` 对任意 uid 生效（原文新建 uid=670 的账号测试删除成功）。
- **为什么成立**：ThinkPHP 路由把 `/Admin/Super/sdel/uid/670.html` 解析到 `Admin\SuperController::sdel()`，URL 参数经 `I('get.uid')` 直接取到；没有登录校验的 use 端访问即可执行删除。另注意 `where('uid='.$uid)` 本身也是字符串拼接（数字参数），未做 intval。

## 触发条件

- ThinkPHP 后台控制器（原文 ThinkPHP 3.2.0 交易系统 `Application\Admin\Controller\SuperController.class.php`）某个危险动作方法漏掉 `checklogin()` 等鉴权调用；
- 路由可达（`/index.php/Admin/Super/sdel/uid/<uid>.html`），无需有效登录态；
- 数据库 `wp_userinfo` 等管理员表存在、uid 可遍历。

## 利用步骤

1. 审计后台 Controller：全局搜 `checklogin(` 的调用分布，找没写鉴权调用的动作方法（本例 `sdel()`）。
2. 构造请求 `GET /index.php/Admin/Super/sdel/uid/670.html`（无需有效 PHPSESSID）。
3. 返回「成功删除管理员！」即删除成功（可对照 MySQL monitor 的 `DELETE FROM wp_userinfo WHERE uid=670`）。
4. 遍历 uid（1..N）遍历删除管理员账号。

## PoC

```http
GET /index.php/Admin/Super/sdel/uid/670.html HTTP/1.1
Host: 127.0.0.1
Cookie: PHPSESSID=test
```

```text
# 响应：成功删除管理员！
# 数据库侧：DELETE FROM wp_userinfo WHERE uid=670
```

## 变体与关联

- 变体：其他漏调 checklogin()/鉴权注解的控制器方法（增删改用户、改配置等）同样成立；同类"后台只按约定逐方法鉴权"的框架（ThinkPHP3 各 CMS）高发。
- 关联：鉴权在危险操作之后（先删后 302）、后台只校验登录不校验角色、单动作漏权限注解等。
- 边界：全局中间件/基类统一鉴权、或方法内做了 `session` 判断时失效；uid 非数字/无该行时返回删除失败。

## 检测与防御

- 鉴权统一在基类构造器/中间件做，不靠每个方法手写；后台加操作日志与二次确认。
- 审计：把「动作 → 是否有鉴权调用」做表，找漏网方法。
- 检测：未登录状态访问 `/Admin/...` 的 DELETE 类路由（返回 success），日志中出现异常 uid 遍历与大量 `sdel` 请求。
