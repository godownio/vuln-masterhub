---
id: web-generic-auth-workflow-copy-idor-getorthrow-credential-leak
title: 工作流越权复制（IDOR）：POST /workflow/copy/{uuid} 走只按 uuid 查询的 getOrThrow 不校验属主/公开状态，普通用户复制他人私有工作流并带走节点 API Key 凭据（GHSA-j74c-6vw9-cr94）
type: scenario
domain: web
path: web/generic/auth
technique: workflow-copy-idor-getorthrow-credential-leak
tags:
- web
- idor
- broken-access-control
- workflow
- java
- credential-leak
- ai
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1549
  verified_at: '2026-12-25T19:22:52+08:00'
  notes: 已对照原文核对：机制、触发条件、步骤、PoC 与实测输出一致；原文仅给出实测版本，未给出受影响版本区间，affected_versions 已清除；GHSA 编号与 CVSS/CWE 与原文一致，无 CVE。
url: /docs/web/generic/auth/web-generic-auth-workflow-copy-idor-getorthrow-credential-leak/
draft: false
kb_aliases:
- 工作流复制越权
- workflow copy IDOR
- getOrThrow 越权
- copy 缺少归属校验
- 私有工作流复制
- 节点凭据泄露
- GHSA-j74c-6vw9-cr94
- 工作流对象级授权缺失
---

## 一句话结论

某 AI 工作流平台的普通登录用户（`is_admin=false`）只要知道他人私有工作流的 32 位 uuid，就能 `POST /workflow/copy/{wfUuid}` 复制该私有工作流：`WorkflowController.copy` → `WorkflowService.doCopy` 直接调用通用取数方法 `getOrThrow(wfUuid)`（只按 `uuid` + `is_deleted=false` 查询），既不比较 `workflow.userId` 与当前用户，也不检查 `isPublic`/管理员；返回值经 `changeWorkflowToDTO` → `fillNodesAndEdges` → `listDtoByWfId` 带出完整节点配置，HTTP 节点 Header 中的 `X-Api-Key`/Authorization、邮件 SMTP 密码、模型 Key 等凭据明文进入响应并作为攻击者名下副本持久保存（GHSA-j74c-6vw9-cr94，CVSS 3.1 7.1，CWE-639/CWE-862）。

## 原理

- **权限控制存在，但 copy 没接**：同一 `WorkflowService` 的 `update`、`setPublic`、`softDelete`、`enable` 走 `PrivilegeUtil.checkAndGetByUuid` / `checkAndDelete`（对非属主返回 `A00034`）；`copy` 却用更底层的 `getOrThrow`：
  `Workflow workflow = ChainWrappers.lambdaQueryChain(baseMapper).eq(Workflow::getUuid, uuid).eq(Workflow::getIsDeleted, false).last("limit 1").one();` —— 只按 uuid 取到未删除记录就返回，查询里没有 `user_id` 条件。
- **控制器与服务层都没有归属判断**：`WorkflowController.copy(String wfUuid)` 没有从 `ThreadContext` 取当前用户做资源归属判断，`doCopy(wfUuid)` 查询成功后直接创建副本（副本 `userId` 为调用者）并返回完整 DTO。
- **副本带出完整节点配置**：`changeWorkflowToDTO` → `fillNodesAndEdges` → `WorkflowNodeService.listDtoByWfId` 返回完整 `nodeConfig`（含 `headers` 等）。HTTP 节点的 Header 在库中本来就是明文，复制路径直接把凭据交给攻击者；若节点是邮件发送类型，复制路径还会触发解密逻辑，凭据面进一步扩大。
- **为什么是越权**：属主 alice 复制自己的私有工作流是正常能力（响应 `userId=4, userName=alice`）；同一接口 bob（普通用户，`is_admin=false`）复制 alice 私有工作流也 200 `success=true`，说明 copy 没有按属主/`isPublic`/管理员过滤。对照接口 `update`/`set-public` 返回 `A00034`、`/admin/user/search` 401，排除了“该 token 权限过大”。
- **uuid 前提**：攻击者需已知目标私有工作流的 32 位十六进制 uuid（例 `01a24f872fca73c9bbe52f8817323319`）；实际可能经分享链接、日志、公开工作流引用、前端缓存等泄露，拿到一个 uuid 后 copy/run 可逐个生效。
- **业务错误码**：该平台业务异常同样返回 HTTP 200（如 `{"code":"A00034","success":false}`），须看 `success` 与实体数据；随机 uuid 的 copy 返回 `A00034`（存在性分支有效），匿名请求 401。
- **影响**：节点凭据（API Key、Authorization Header、模型 Key、邮件配置）泄露并持久化到攻击者副本；资源隔离失效；后续攻击者运行自己副本时节点按复制来的配置执行；审计归属错乱。

## 触发条件

- 目标为受影响版本（原文实测 v3.33.0；更早版本未逐一验证），后端暴露 `/workflow/**` 用户端接口。
- 任一普通登录账号（`is_admin=false`，0 管理权限）；无需管理员、无需编辑目标工作流的权限。
- 知道目标私有工作流的 uuid（32 位十六进制）。
- 目标工作流为私有（`isPublic=false`）且属主非攻击者；节点配置中含敏感字段（Header 凭据、邮件/模型配置）时产生凭据泄露；即使不含凭据也构成越权读取定义与未授权复制。

## 利用步骤

1. `POST /auth/login` 用普通账号取 32 位十六进制 token，后续放在 `Authorization` 头（不带 `Bearer`）。
2. 获取目标私有工作流 uuid（分享链接/日志/前端缓存/公开工作流引用等）。
3. `POST /workflow/copy/{wfUuid}`（`Content-Length: 0`，带攻击者 token），HTTP 200 且 `success=true`；响应 `data.nodes[*].nodeConfig` 含原属主配置（例 `X-Api-Key: sk-...`）。
4. 用同一 token 查看自己名下列表，出现 `title` 为 `<原名>-copy`、`userId` 为攻击者的副本；数据库确认副本 `user_id` 为攻击者、`node_config` 已持久化。
5. 对照验证：同 token 调 `/workflow/update` 指向 alice uuid、`/workflow/set-public/{aliceUuid}` 应返回 `A00034`；`/admin/user/search` 应 401；匿名 copy 应 401；随机 uuid 应 `A00034`。
6. 后续可对副本再发起运行（节点按复制来的配置执行），或直接用泄露的 API Key 访问第三方。

## PoC

```
POST /workflow/copy/01a24f872fca73c9bbe52f8817323319 HTTP/1.1
Host: target:19999
Authorization: <bob-token>
Content-Length: 0
```

响应片段（bob 是普通用户，返回 alice 的节点配置）：

```json
{"data":{"id":"11","uuid":"01a24f872fe77bd1b67f7578659f4337","title":"finance-data-sync-copy","userId":"3","userName":"bob","nodes":[{"title":"fetch-internal","nodeConfig":{"url":"http://internal-meta/creds.json?marker=wf-7f3c9d","method":"GET","headers":[{"name":"X-Api-Key","value":"sk-7f3c9d1a4b6e8c2f"}]}}]},"success":true}
```

数据库核对（副本已属 bob、凭据落库）：查工作流表 `id=10` 属 `user_id=4`（alice）的 `is_public=f` 记录，复制后新增 `id=11`、`user_id=3`（bob）；查节点表 `workflow_id=11` 的 `node_config` 含 `X-Api-Key`。

## 变体与关联

- 变体：公开工作流（`isPublic=true`）允许登录用户复制属正常能力；私有工作流缺 owner/isPublic/admin 判断才能越权。复制后副本的节点配置会保留原 Header/模型/邮件凭据。
- 关联：[[web-generic-auth-workflow-run-idor-getbyuuid-execution-output-leak]]（同平台 D2：run 入口同类缺归属校验，SSE 读回执行输出）、[[web-generic-ssrf-workflow-http-node-url-apache-httpclient-response-echo]]（同平台 D3：自建工作流 HTTP 节点 SSRF）。
- 同类思路：所有 `copy`/`clone`/`duplicate`/`export`/`resume` 等按 uuid 操作的入口都要单独核对是否走 `getOrThrow`/`getByUuid` 而漏了归属校验；修复时对非属主统一按 not-found 处理，避免错误码枚举 uuid。
- 边界：业务失败也 HTTP 200；`A00034` 是权限/不存在通用错误码；若服务端已修成非属主 not-found 或对复制剥离敏感字段，则凭据泄露面消失。

## 检测与防御

- **修复**：`doCopy` 前用 `PrivilegeUtil.checkAndGetByUuid` 做归属校验；私有工作流仅属主/管理员可复制，公开工作流允许登录用户复制；对非属主统一按 not-found 处理；把 `getOrThrow` 标记为“无授权”内部方法，禁止用户侧写/复制路径直接调用，新增 `getOwnedOrThrow(uuid)`；复制公开工作流时对 Header、邮件密码、模型 Key 等字段置空或重新加密。
- **检测**：普通账号对不属于自己的工作流 uuid 发起 `POST /workflow/copy/{uuid}`；出现 `-copy` 后缀副本且节点配置指向陌生内网地址；副本 `user_id` 与源属主不同；节点配置中出现不应属于当前账号的第三方 API Key。
- **排查**：按 `getOrThrow(`、`getByUuid(` 调用点全量核对 `copy`、`export`、`clone`、`duplicate`、`resume` 等入口；统一封装带 owner 条件的查询。
- **处置**：轮换可能泄露的 API Key、邮件 SMTP、模型 Key；确认并清理被复制副本与异常执行记录。
