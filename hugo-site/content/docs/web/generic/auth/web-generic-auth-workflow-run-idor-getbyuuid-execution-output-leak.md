---
id: web-generic-auth-workflow-run-idor-getbyuuid-execution-output-leak
title: 工作流越权运行（IDOR）：POST /workflow/run/{uuid} 的 streaming/blocking 入口只查 getByUuid 存在与 is_enable，不校验属主/公开状态，普通用户触发他人私有工作流并凭 SSE 读取内网响应（GHSA-37vf-4wcr-pfjx）
type: scenario
domain: web
path: web/generic/auth
technique: workflow-run-idor-getbyuuid-execution-output-leak
tags:
- web
- idor
- broken-access-control
- workflow
- java
- sse
- ai
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1549
  verified_at: '2026-12-25T19:22:55+08:00'
  notes: 已对照原文核对：机制、触发条件、步骤、PoC 与实测输出一致；原文仅给出实测版本，未给出受影响版本区间，affected_versions 已清除；GHSA 编号与 CVSS/CWE 与原文一致，无 CVE。
url: /docs/web/generic/auth/web-generic-auth-workflow-run-idor-getbyuuid-execution-output-leak/
draft: false
kb_aliases:
- workflow run 越权
- 工作流运行 IDOR
- getByUuid 缺归属校验
- streaming blocking 漏校验
- SSE 越权读执行输出
- GHSA-37vf-4wcr-pfjx
- 工作流执行越权
---

## 一句话结论

某 AI 工作流平台的 `POST /workflow/run/{wfUuid}` 的 SSE 入口 `WorkflowStarter.streaming(user, workflowUuid, inputs)` 与 `blocking` 入口都只调用 `workflowService.getByUuid(workflowUuid)`（按 `uuid` + `is_deleted=false` 查询）并检查 `null` 与 `is_enable`，不比较 `workflow.userId` 与 `user.getId()`、也不检查 `isPublic`；任一普通登录用户在知道他人私有工作流 uuid 时即可运行它。节点配置完全来自属主（HTTP/邮件/模型节点），HTTP 节点响应正文写入节点输出并经 SSE `[NODE_OUTPUT]`/`[DONE]` 返回、`blocking`/执行详情同样可读，所以“越权执行”同时变成“读取内网响应”（GHSA-37vf-4wcr-pfjx，CVSS 3.1 7.1，CWE-639/CWE-862）。

## 原理

- **两个入口都只查存在与启用**：`streaming` 里 `Workflow workflow = workflowService.getByUuid(workflowUuid); if (null == workflow) { sseManager.sendErrorAndComplete(...); return sseEmitter; } else if (Boolean.FALSE.equals(workflow.getIsEnable())) { ... } self.asyncRun(user, workflow, userInputs, sseUuid);`；`blocking` 同样 `getByUuid` 后只判 `A_WF_NOT_FOUND` / `A_WF_DISABLED`。两处都没有比较 `workflow.getUserId()` 与 `user.getId()`，也没有检查 `isPublic`。
- **查询层**：`WorkflowService.getByUuid(uuid)` 是 `ChainWrappers.lambdaQueryChain(baseMapper).eq(Workflow::getUuid, uuid).eq(Workflow::getIsDeleted, false).last("limit 1").one();`——只按 uuid 取数，不承担授权职责。
- **为什么能读到内网**：`WorkflowEngine` 按 `workflow.getId()` 加载属主配置的节点与边；HTTP 节点把响应正文写入节点输出，SSE 把 `[NODE_OUTPUT_*]` 与 `[DONE]` 的 `output.value` 返回给调用者（`status_code` 也是输出）。所以攻击者无法直接编辑属主配置，但可以触发它并读到 HTTP 节点响应。
- **实测**：bob（`user_id=3`，普通用户）`POST /workflow/run/01a24f872fca73c9bbe52f8817323319`（alice 的私有工作流）→ HTTP 200，SSE 依次返回 `[START]`（`workflowId:10`）、`[NODE_OUTPUT_20df...]`（`value` 含 `internal-meta` 响应：`access_key_id: AKIAIOSFODNN7EXAMPLE`、`secret_access_key`、`internal_admin_token: sess_9f3c2a7b1e4d8c6f`）与 `status_code:200`、`[DONE]` 带完整输出。`internal-meta` 访问日志新增来自后端 `172.18.0.6`、UA `Apache-HttpClient/4.5.13 (Java/21.0.13.1)` 的 GET 请求。
- **执行归属错位**：`workflow_runtime` 记录 `id=5, user_id=3 (bob), workflow_id=10, wf_owner=4 (alice), status=1`——系统把 bob 的请求当作一次合法运行落库，执行的却是 alice 的工作流，审计归属被混淆。
- **对照**：同一 bob token 打 `/workflow/update` 指向 alice uuid、`/workflow/set-public/{aliceUuid}` 返回 `A00034`（被 `PrivilegeUtil` 拦截）；`/admin/user/search` 401；随机 uuid 的 run → `Workflow not found`/`A00034`；匿名 401。说明权限体系本身在，只是 run 入口漏了归属校验。
- **后果扩大**：除读取内网响应外，还能触发属主配置的邮件节点、模型节点（消耗属主额度、以属主身份向第三方发起请求）；与自建工作流 SSRF 组合时可用属主网络位置。业务异常同样返回 HTTP 200，SSE 场景看是否出现 `event:[DONE]` 与真实 `output`，业务失败会返回 `event:[ERROR] data:Workflow not found`。

## 触发条件

- 目标为受影响版本（原文实测 v3.33.0；更早版本未逐一验证），后端暴露 `/workflow/run/{uuid}`（streaming）或 blocking 执行入口。
- 任一普通登录账号（`is_admin=false`，0 管理权限）；不需要编辑目标工作流的权限。
- 知道他人私有工作流的 uuid（32 位十六进制，来源同 copy 场景：分享链接/日志/前端缓存等）。
- 目标工作流 `is_deleted=false` 且 `is_enable=true`（被禁用时返回 `A_WF_DISABLED`/错误事件，不执行）。
- 工作流中存在可观测输出的节点（HTTP 节点把响应正文写进输出；邮件/模型节点产生副作用）。

## 利用步骤

1. `POST /auth/login` 用普通账号取 32 位十六进制 token，后续放在 `Authorization` 头（不带 `Bearer`）。
2. 获取目标他人私有工作流 uuid。
3. `POST /workflow/run/{wfUuid}`，`Content-Type: application/json`，body `{"inputs":[]}`，带攻击者 token。
4. 读取 SSE 流：`event:[START]` → `event:[NODE_OUTPUT_*]`（解析每个 `content.value` 与 `name`，`name=output` 为响应正文、`name=status_code` 为状态码）→ `event:[DONE]`（完整 output）。
5. 也可从业务页面/执行详情/`workflow_runtime` 查看本次执行输出与归属。
6. 对照验证：同 token 调 `/workflow/update`、`/workflow/set-public/{aliceUuid}` 应返回 `A00034`，`/admin/user/search` 401；匿名 run 401；随机 uuid 返回 not found。
7. 结合 D3：如属主未配置可观测 HTTP 节点，可用自建工作流 HTTP 节点 SSRF 自行指定目标；D2 则能复用属主已配置的内部 URL 与凭据。

## PoC

```
POST /workflow/run/01a24f872fca73c9bbe52f8817323319 HTTP/1.1
Host: target:19999
Authorization: <bob-token>
Content-Type: application/json

{"inputs":[]}
```

SSE 响应（节选，bob 运行 alice 私有工作流）：

```
event:[START]
data:{"id":"5","uuid":"01a24f87302b7388a23565ecc0d3babb","workflowId":"10","status":1}

event:[NODE_OUTPUT_20dfa5d5dd1ede4370765c13d17fd729]
data:{"content":{"title":"响应内容","type":1,"value":"{\n  \"service\": \"internal-meta\",\n  \"access_key_id\": \"AKIAIOSFODNN7EXAMPLE\",\n  \"secret_access_key\": \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\",\n  \"internal_admin_token\": \"sess_9f3c2a7b1e4d8c6f\"\n}\n"},"name":"output"}

event:[NODE_OUTPUT_20dfa5d5dd1ede4370765c13d17fd729]
data:{"content":{"title":"http状态码","type":1,"value":"200"},"name":"status_code"}

event:[DONE]
data:{"output":{"title":"","type":1,"value":"{...internal-meta JSON...}"}}
```

服务端证据：`internal-meta` 访问日志 `172.18.0.6 - - [...] "GET /creds.json?marker=wf-7f3c9d HTTP/1.1" 200 273 "-" "Apache-HttpClient/4.5.13 (Java/21.0.13.1)" "-"`；`workflow_runtime` 中 `id=5, user_id=3, workflow_id=10, wf_owner=4`。

## 变体与关联

- 关联：[[web-generic-auth-workflow-copy-idor-getorthrow-credential-leak]]（同平台 D1：copy 入口同类缺归属校验，先拿节点凭据）、[[web-generic-ssrf-workflow-http-node-url-apache-httpclient-response-echo]]（同平台 D3：自建工作流 HTTP 节点 SSRF，可自行指定内网目标）。
- 变体：执行入口有 `streaming`（SSE）与 `blocking` 两处，修复要两处都加；`resume`、`WorkflowRuntimeController`、外部 API `ExtWorkflowController` 等按 uuid 触发执行的入口也应同样排查。
- 触发字段：`is_enable=false` 被拦（`A_WF_DISABLED`），`is_deleted=true` 查不到；`is_public` 与属主均未参与判断。
- 同类思路：有权限控制的平台里，按 uuid 执行的入口（run/resume/execute/trigger）只做存在性检查而不校验对象归属，属于典型 BOLA/IDOR；用同一 token 比较“owner 接口成功、update/set-public 被拒”可快速确认入口遗漏。

## 检测与防御

- **修复**：`streaming` 与 `blocking` 共用 `WorkflowService.getRunnableByUuid(uuid, user)`，查询后判断 `isPublic || workflow.userId == user.id || user.isAdmin`，不满足统一按 not-found 处理；同时排查 `resume`、`WorkflowRuntimeController`、`ExtWorkflowController` 等入口；运行记录同时保存 `workflow_owner_id` 与 `executor_id`。
- **检测**：`workflow_runtime` 中出现 `user_id` 与 `workflow_id` 属主不一致的执行记录；普通账号对不属于自己的工作流 uuid 发起 `POST /workflow/run/{uuid}`；SSE 输出频繁包含内网地址/内部服务 JSON。
- **处置**：检查越权执行记录与内网服务访问日志（含 loopback 接口），轮换属主节点中可能被触发的凭据；隔离可疑工作流。
- **加固**：所有按 uuid 操作的用户侧接口统一使用带属主条件的查询，禁止直接复用 `getByUuid`/`getOrThrow`；对象不存在与无权统一错误，避免枚举。
