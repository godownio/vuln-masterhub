---
id: web-generic-auth-learnpress-accept-become-teacher-unauth-role-escalation
title: LearnPress learn_press_accept_become_a_teacher 挂在 plugins_loaded 且无权限校验：未登录请求把任意用户提升为教师角色（CVE-2020-11511）
type: scenario
domain: web
path: web/generic/auth
technique: wordpress-plugins-loaded-request-handler-missing-permission-role-escalation
tags:
- web
- wordpress
- plugin
- lms
- learnpress
- authorization
- missing-permission-check
- role-escalation
- php
- cve-2020-11511
cve:
- CVE-2020-11511
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: < 3.2.6.7（原文标记）
verification:
  verified_by: V1186
  verified_at: '2026-12-13T20:25:33+08:00'
  notes: 已对照原文核对：plugins_loaded 挂载、无权限/nonce 校验直接 set_role、/wp-admin/?action=accept-to-be-teacher&user_id= 触发路径与原文一致；原文明确低于 3.2.6.7，affected_versions 已确认；PoC 未实测
url: /docs/web/generic/auth/web-generic-auth-learnpress-accept-become-teacher-unauth-role-escalation/
draft: false
kb_aliases:
- CVE-2020-11511
- LearnPress 权限提升
- learn_press_accept_become_a_teacher
- accept-to-be-teacher
- LMS 教师角色提升
- 未授权角色变更
---

## 一句话结论

LearnPress 把 `learn_press_accept_become_a_teacher()` 直接挂在 `plugins_loaded` 钩子上，函数只判断 `action` 等于 `accept-to-be-teacher` 且 `user_id` 非空，没有校验当前用户身份、权限或 nonce，就对请求 `user_id` 对应的账户执行 `set_role(LP_TEACHER_ROLE)`；任何未登录请求（如带参数的 `/wp-admin/` 请求）都会在插件加载阶段把任意用户（包括攻击者自己）升级为教师角色（CVE-2020-11511）。

## 原理

- **挂载点决定了未授权可达**：`add_action('plugins_loaded', 'learn_press_accept_become_a_teacher')`。`plugins_loaded` 在每次 WordPress 请求加载完全部插件后触发，早于后台鉴权重定向与模板渲染，因此未登录请求也会执行该回调。
- **回调逻辑**：读取 `$_REQUEST['action']` 与 `$_REQUEST['user_id']`；只要两者非空且 `action == 'accept-to-be-teacher'`，就调用 `learn_press_user_maybe_is_a_teacher($user_id)` 判断，若不是教师则 `new WP_User($user_id)` → `set_role(LP_TEACHER_ROLE)`，并删除对应的 become-teacher transient、触发 `learn_press_user_become_a_teacher` 动作、重定向到带 `become-a-teacher-accepted=yes` 的地址。
- **缺失的校验**：没有 `current_user_can('manage_options')` 一类能力判断、没有 nonce、没有管理员会话要求；`user_id` 完全来自请求，构成“全局钩子上的请求处理 + 无权限校验 + 攻击者可控目标用户”的组合。
- **为什么 WP 不会兜底**：`WP_User::set_role()` 是插件代码直接调用的角色写入 API，本身不检查调用者权限；WordPress 的能力模型依赖调用方自行校验，插件不校验就等于对任何请求者开放。
- **影响**：教师角色在 LMS 中可创建/管理课程、查看学生与课程数据，部分场景可接触报名与支付信息；从学生/匿名状态提升为教师是明确的权限边界跨越。

## 触发条件

- 目标安装并启用 LearnPress 低于 3.2.6.7（原文标记）的版本。
- 攻击者知道或能枚举目标用户的 `user_id`（作者归档重定向、REST 用户接口、注册后自见 ID 等）。
- 无需登录；任意会加载插件的入口（`/wp-admin/`、前台页面等）都可触发，因为钩子在 `plugins_loaded`。
- 目标账号当前不是教师角色。

## 利用步骤

1. 获取目标 `user_id`：如访问 `/?author=1` 观察 301 跳转的 author slug，或通过 `/wp-json/wp/v2/users`、注册流程获得 ID；攻击者也可用自己注册的账号 ID。
2. 发送请求 `GET /wp-admin/?action=accept-to-be-teacher&user_id=<id> HTTP/1.1`（也可用任意会加载插件的路径携带同名参数）。
3. 服务端在 `plugins_loaded` 阶段执行回调，把该用户角色设置为 teacher；响应通常会 302 到带 `become-a-teacher-accepted=yes` 的地址。
4. 用该账号登录/刷新会话，确认后台出现教师菜单、可管理课程（角色能力变化）。

## PoC

```http
GET /wp-admin/?action=accept-to-be-teacher&user_id=2 HTTP/1.1
Host: target
Connection: close
```

无命令回显，以目标账号角色变为 teacher 作为验证结果；若目标是攻击者自己的账号，直接登录即可看到教师后台。

## 变体与关联

- **同类模式**：把提权/敏感操作逻辑挂在 `plugins_loaded`、`init`、`admin_init` 等全局钩子上，仅凭 `action` 参数分发且不做 `current_user_can()`/nonce 校验，是 WordPress 插件权限提升的常见形态；审计时优先搜全局钩子内的 `set_role`、`wp_update_user`、`update_user_meta`。
- **关联**：[[web-generic-auth-wordpress-idx-broker-wrapper-page-missing-capability]]（WordPress 插件 AJAX 缺能力校验的越权形态）、[[web-generic-auth-wordpress-profile-builder-email-leading-space-autologin-takeover]]（WordPress 账号接管）。
- **边界**：补丁版本以上、插件未启用、`user_id` 不存在或目标已是教师时不生效；教师仍非管理员，若需管理员权限要继续寻找其他漏洞或配置缺陷。

## 检测与防御

- **检测**：未登录请求中出现 `action=accept-to-be-teacher` 与 `user_id` 参数；`plugins_loaded` 阶段发生的角色变更；用户角色从 subscriber/student 变为 teacher 的审计事件与异常时间点。
- **防御**：升级 LearnPress 至修复版本；若需保留功能，改为带 `current_user_can()` + `check_admin_referer()` 的管理端审批流程，不在全局钩子处理角色变更；对 `set_role` 调用做代码审计与告警；记录并复核角色变更日志。
