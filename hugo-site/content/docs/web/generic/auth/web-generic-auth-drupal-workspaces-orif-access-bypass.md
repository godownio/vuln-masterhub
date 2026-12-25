---
id: web-generic-auth-drupal-workspaces-orif-access-bypass
title: Drupal 8.7.4 Workspaces 模块 bypassAccessResult() 用 orIf 合并访问结果：匿名用户未登录即可新增/修改/删除文章（CVE-2019-6342）
type: scenario
domain: web
path: web/generic/auth
technique: drupal-workspaces-orif-access-result-bypass
tags:
- web
- php
- drupal
- access-control
- auth-bypass
- workspaces
- access-result-merge
- unauth-content-write
cve:
- CVE-2019-6342
severity: high
confidence: high
status: verified
affected_versions: Drupal 8.7.4
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1295
  verified_at: '2026-12-15T07:08:17+08:00'
  notes: 已对照原文全文与 15 张图核对：bypassAccessResult() 源码与补丁 diff（orIf→andIf）、AccessResultAllowed/AccessResultNeutral 调试结果、checkAccess 抛异常及修复后 403 截图均一致；受影响版本原文明确标注 Drupal 8.7.4；dedup 候选均为不同 CVE/不同 sink，非同一链。未复现点：默认 Live 工作区属主为 uid 0 系由匿名可复现结果推断。
url: /docs/web/generic/auth/web-generic-auth-drupal-workspaces-orif-access-bypass/
draft: false
kb_aliases:
- CVE-2019-6342
- SA-CORE-2019-008
- Drupal Workspaces 访问绕过
- bypassAccessResult orIf 权限绕过
- Drupal 8.7.4 匿名发布文章
---

## 一句话结论

Drupal 8.7.4 启用 Workspaces 实验模块后，模块权限检查 `bypassAccessResult()` 把工作区属主判定（`AccessResult::allowedIf($active_workspace->getOwnerId() == $account->id())`）与 `bypass entity access own workspace` 权限判定用 `orIf()` 以 OR 语义合并：匿名用户 uid=0 与当前激活工作区 owner id 相等使前项为 `AccessResultAllowed`，即使无权限的 `allowedIfHasPermission()` 返回 Neutral 也无法否决它，最终结果仍是 Allowed，匿名用户未登录即可访问 `/node/add/article` 发布文章，并新增/修改/删除文章、上传附件。官方补丁把 `orIf` 改为 `andIf`（AND 语义）后，结果变为 Neutral → 403 Access denied。

## 原理

- **权限检查调用链**：请求进入 `RouterListener::onKernelRequest()` → `AccessAwareRouter::matchRequest()` → `AccessManager::checkRequest()` → `AccessManager::performCheck()`（用 `call_user_func_array` 回调 access service）→ `NodeAddAccessCheck::access()` → `NodeAccessControlHandler::createAccess()` → `EntityAccessControlHandler::createAccess()`（按 `$function = module . '_' . $hook` 拼出 `workspaces_entity_create_access()`）→ `workspaces\EntityAccess::entityCreateAccess()` → `bypassAccessResult($account)`。
- **bypassAccessResult() 内部**（原文代码与截图）：
  - `$owner_has_access = AccessResult::allowedIf($active_workspace->getOwnerId() == $account->id())->cachePerUser()->addCacheableDependency($active_workspace);` —— 匿名用户 uid 为 0，与当前激活工作区的 owner id 相等（默认 Live 工作区的属主即 uid 0），故返回 `AccessResultAllowed`；
  - `$access_bypass = AccessResult::allowedIfHasPermission($account, 'bypass entity access own workspace');` —— 匿名/认证用户默认都没有该权限，返回 `AccessResultNeutral`（带 reason，即"权限不足"）；
  - `return $owner_has_access->orIf($access_bypass);`
- **根因是合并运算符语义**：`orIf()` 为 OR 语义——综合分支里当 `$this->isAllowed() || $other->isAllowed()` 时结果取 `static::allowed()`；一侧已是 Allowed，另一侧 Neutral 不会使其失效，最终返回 `AccessResultAllowed`（原文调试图显示结果为 `AccessResultAllowed`）。补丁改为 `andIf()` 后走 AND 语义：只有两侧都 Allowed 才 Allowed，`Allowed && Neutral` 落入 else 分支返回 `AccessResultNeutral`（reason: The 'bypass entity access own workspace' permission is required.），随后 `AccessAwareRouter::checkAccess()` 中 `if (!$access_result->isAllowed())` 为真，抛出 `AccessDeniedHttpException`，页面返回 Access denied / 403。
- **为什么成立**：`bypassAccessResult()` 的注释即表明该权限设计上是危险的"一旦在自己拥有的工作区里就拥有一切权限"的设定，正常应在后台 `admin/people/permissions` 配置；但实现把它错误地用 orIf 并入，导致默认未授权时权限判断退化为"只看工作区归属"，匿名用户因 uid 0 命中属主判定而直接放行。

## 触发条件

- Drupal 版本为 8.7.4（原文明确标注受影响版本：`Drupal Version == 8.7.4`）。
- 启用核心实验模块 Workspaces（Drupal 8.6 起随核心提供，默认不启用，需管理员在 `/admin/modules` 安装）。
- 攻击者无需登录（匿名）；匿名用户未被授予 `bypass entity access own workspace` 权限（默认即如此）。

## 利用步骤

1. 管理员在 `/admin/modules` 勾选 Workspaces 模块并安装（页面顶部出现 Stage/Live 工作区切换）。
2. 未登录浏览器访问 `/node/add/article`（如站点装在 `/drupal-8.7.4/` 下则为其下的 `node/add/article`），无需作者或管理员权限，直接进入添加文章页面。
3. 提交表单即可由匿名用户发布文章；首页可见 `Submitted by Anonymous (not verified)`。
4. 同类受影响操作包括文章的新增、修改、删除、上传附件等基本增删改操作。

## PoC

无 PoC 代码（纯未授权访问，无需 payload）：

- 复现即：启用 Workspaces 后，匿名直接访问 `GET /node/add/article` → 200 且可提交文章。
- 补丁生效后同样请求返回 `403 Forbidden` / Access denied（原文请求示例为 POST `/node/add/page`，修复后返回 403）。

## 变体与关联

- 根因类型「AccessResult 合并运算符语义误用」：`orIf`/`andIf` 选错导致权限结果反转；审计 Drupal 定制模块中所有 `AccessResult` 链式合并可复用此思路。
- 调度与 code path 参考：`workspaces_entity_create_access()` 只是众多 hook 之一，`NodeAccessControlHandler`/`EntityAccessControlHandler` 是 Drupal 实体访问控制的通用入口。
- 同组件其他漏洞（库内已有卡片）：CVE-2019-6340（HAL JSON 反序列化 RCE）、CVE-2018-7600（Drupalgeddon2）、drush 重置密码等，与本卡根因不同，仅作组件关联。
- 修复/缓解：升级 Drupal 至修复版本；无法升级时在 8.7.4 上关闭 Workspaces 模块。

## 检测与防御

- 升级到包含 SA-CORE-2019-008 修复的 Drupal 版本（`bypassAccessResult()` 中 `orIf` → `andIf`）。
- 不使用实验模块 Workspaces 时保持其禁用（8.7.4 上直接关闭即可消除影响）。
- 代码审计要点：权限判定默认应拒绝；检查所有 `AccessResult::allowedIf...()->orIf(...)` 组合，确认意图是"或"还是"且"。
- 日志检测：匿名用户（uid 0）创建/更新/删除 node 的 watchdog 记录；匿名对 `/node/add/*` 的 200 访问；内容列表出现 `Anonymous (not verified)` 发布的文章。
