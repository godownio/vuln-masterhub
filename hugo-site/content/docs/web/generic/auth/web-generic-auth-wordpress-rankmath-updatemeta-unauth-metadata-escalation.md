---
id: web-generic-auth-wordpress-rankmath-updatemeta-unauth-metadata-escalation
title: WordPress Rank Math SEO 插件 updateMeta REST 路由漏写 permission_callback：未授权调用 update_metadata 改写 wp_capabilities/wp_user_level 把订阅者提权为管理员
type: scenario
domain: web
path: web/generic/auth
technique: wordpress-rest-route-missing-permission-callback-arbitrary-update-metadata
tags:
- web
- wordpress
- plugin
- rest-api
- authorization
- missing-permission-callback
- privilege-escalation
- metadata
- php
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1193
  verified_at: '2026-12-13T22:29:25+08:00'
  notes: 已对照原文全文与23张图片核对：gutenberg_routes 缺 permission_callback、回调取 objectID/objectType/meta 逐键 update_metadata、订阅者 wp_capabilities/wp_user_level 提权 PoC 与修复代码 get_object_permissions_check 均一致；原文仅写 1.0.41.2 修复，未明确受影响区间，affected_versions 未填
url: /docs/web/generic/auth/web-generic-auth-wordpress-rankmath-updatemeta-unauth-metadata-escalation/
draft: false
kb_aliases:
- Rank Math updateMeta 未授权
- 任意元数据修改
- wp_capabilities 篡改提权
- wp_user_level 修改
- update_metadata 任意调用
- WordPress 元数据提权
- register_rest_route 缺 permission_callback
---

## 一句话结论

Rank Math SEO 插件在 `gutenberg_routes()` 中用 `register_rest_route()` 注册 `/rankmath/v1/updateMeta` 时没有提供 `permission_callback`，任何未认证访问者都能调用回调 `update_metadata()`；回调从请求里直接取 `objectID`、`objectType`、`meta` 并逐键调用 WordPress 核心 `update_metadata()`，于是可以把任意用户（或文章、评论）的元数据改成任意值——例如把订阅者账号的 `wp_user_level` 改为 10、`wp_capabilities` 改为 administrator，完成提权。

## 原理

- WordPress REST API 的 `register_rest_route()` 用 `permission_callback` 决定路由是否允许访问；省略该参数时路由默认对所有访问者开放（相当于 `__return_true`），WordPress 只会给开发者提示，不会拦截请求。
- Rank Math 的 `/updateMeta` 路由只声明了 `methods => WP_REST_Server::CREATABLE`（POST）与 `callback => [$this, 'update_metadata']`，既没有 `permission_callback`，回调内部也没有 `current_user_can()` 之类的检查。
- 回调从 `$request->get_param()` 取 `objectID`、`objectType`、`meta`，对 `$meta` 中每个键值对调用核心函数 `update_metadata($object_type, $object_id, $meta_key, $value)`；值为空时改走 `delete_metadata()`。`Sanitize` 只对值做格式过滤，不构成任何权限校验。
- 核心 `update_metadata()` 是 `update_user_meta()` / `update_post_meta()` / `update_comment_meta()` 的共同底层，按 `$meta_type` 写入对应元数据表（wp_usermeta / wp_postmeta / wp_commentmeta），它本身不判断调用者是否有权修改该对象，权限应由调用方负责。
- WordPress 的角色与等级就存在用户元数据里：`wp_capabilities`（序列化数组，如 `a:1:{s:13:"administrator";b:1;}`）与 `wp_user_level`（管理员 10、订阅者 0）。能任意写这两个键就等于能任意改角色，因此"任意元数据写"在这里直接等价于"任意用户提权/降权"。
- 要精准提权自己的账号需要知道其 user_id；个人资料页的页面源码中带有当前用户的 `userid` 字段，登录自己的低权限账号即可读出，不需要管理员权限。

## 触发条件

- 目标安装存在该缺陷的 Rank Math SEO 插件（原文标注 1.0.41.2 版本修复），插件启用且 REST API 可访问（`/wp-json/` 默认开放）。
- 接口本身无需任何账号；若要提权自己的账号，需先注册一个低权限账号，并知道其 user_id（可从个人资料页源码获取）。
- 路由未被 WAF/安全插件额外拦截。

## 利用步骤

1. 访问 `/wp-json/` 枚举路由，确认存在 `rankmath/v1/updateMeta`（POST）。
2. 登录自己的订阅者账号，打开个人资料页查看源码，找到 `userid` 字段的值（如 4）。
3. 向 `/wp-json/rankmath/v1/updateMeta` 发送 POST：`objectID=<自己的 user_id>`、`objectType=user`、`meta[wp_user_level]=10`、`meta[wp_capabilities][administrator]=1`。
4. 响应 200 且 body 为 `true`；该账号的 `wp_capabilities` 变为 administrator、`wp_user_level` 变为 10，刷新后台角色即为管理员。
5. 同一接口也可用 `objectType=post` / `comment` 加任意对象 ID 修改或删除对应元数据。

## PoC

```http
POST /wordpress/wp-json/rankmath/v1/updateMeta HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 88

objectID=4&objectType=user&meta[wp_user_level]=10&meta[wp_capabilities][administrator]=1
```

```text
HTTP/1.1 200 OK
Content-Type: application/json; charset=UTF-8

true
```

执行后目标用户的 wp_usermeta 中 `wp_capabilities` 为 `a:1:{s:13:"administrator";b:1;}`、`wp_user_level` 为 10。

## 变体与关联

- 变体：`objectType=post` / `comment` 可修改任意文章、评论的元数据（如页面模板、SEO 字段等）；`meta` 值为空时会调用 `delete_metadata()` 删除元数据。
- 变体：对管理员账号写入低权限的 `wp_capabilities` 可反向降权、把管理员锁死。
- 关联：[[web-generic-auth-wordpress-rest-route-missing-permission-callback]]（其他插件漏写 permission_callback 的 REST 路由，未授权调用插件回调）。
- 关联：[[web-generic-auth-wordpress-rest-header-password-check-missing]]（WordPress REST 认证逻辑缺陷的另一形态）。
- 关联：[[web-generic-auth-learnpress-accept-become-teacher-unauth-role-escalation]]（WordPress 插件未授权角色提升的另一形态）。

## 检测与防御

- 防御：每个 `register_rest_route()` 必须显式提供 `permission_callback`；不要把 `objectID/objectType/meta` 这类通用元数据写接口暴露给外部。
- 防御：若业务确需更新元数据，应按对象类型做对象级校验（如 `current_user_can('edit_post', $id)`），并对可写 meta_key 做白名单。原文修复版 1.0.41.2 补上了 `get_object_permissions_check`：对 `post` 校验 `edit_post`/`edit_others_posts`，其他对象类型直接拒绝。
- 防御：升级 Rank Math 至 1.0.41.2 及以上；无法升级时在 WAF/反向代理层阻断未认证访问 `/wp-json/rankmath/v1/updateMeta`。
- 检测：审计插件源码中 `register_rest_route` 是否缺 `permission_callback`（WordPress 5.5+ 会打 `_doing_it_wrong` 提示）；监控 `/wp-json/*/updateMeta` 的未认证 POST，以及 `wp_capabilities`/`wp_user_level` 的异常变更（尤其指向新注册账号）。
