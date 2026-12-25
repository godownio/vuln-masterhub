---
id: mobile-android-exported-activity-enumerate-unauth-business-function
title: 全导出 Activity 遍历：objection 拉起无鉴权业务页直接查询/新增服务端数据
type: scenario
domain: mobile
path: mobile/android
technique: android-exported-activity-enumerate-unauth-business-function
tags:
- android
- exported-activity
- component-exposure
- objection
- frida
- unauth-access
- business-logic
- mobile
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1050
  verified_at: '2026-12-10T18:51:12+08:00'
  notes: 已对照原文全文与图04-05核对：Manifest全导出、objection枚举拉起Activity、员工信息查询页无鉴权查询并成功新增数据均与原文一致；别名objecting已修正为objection；dedup仅related非同链；未复跑
url: /docs/mobile/android/mobile-android-exported-activity-enumerate-unauth-business-function/
draft: false
kb_aliases:
- 导出 Activity 遍历
- objection 拉起 Activity
- objection list activities
- Activity 越权
- 客户端功能未验权
- 员工信息查询 Activity
---

## 一句话结论

当 Manifest 中业务 Activity 全部处于导出状态、且页面内的查询/新增等功能只以“能进入该页面”作为权限边界时，测试者可用 objection 枚举并逐个拉起 Activity，直接触达员工信息查询等高权限业务功能，并让服务端执行查询、新增等操作——组件导出把页面入口变成了绕过功能权限的入口。

## 原理

- `android:exported="true"`（或带 intent-filter 时的历史默认导出）的 Activity 可被同设备上的其他应用和调试工具直接启动；objection 通过 Frida 注入目标进程后，`android hooking list activities` 枚举应用内全部 Activity，`android intent launch_activity <类名>` 以应用自身上下文发起显式 Intent 将其拉起，既不依赖桌面入口也不依赖登录流程。
- 本例 Manifest 中 Activity 呈全导出状态；遍历启动后发现一个员工信息查询 Activity：页面直接展示查询功能，未对操作者做身份/角色校验，查询数据正常返回，新增数据也成功提交，即“没有对操作的行为进行验权”。
- 为什么成立：Android 组件模型把“可被外部启动”和“谁有权执行功能”分离——exported 只控制入口可达性，不表达授权。若开发者把“用户能进这个页面”当成权限控制，一旦页面被导出或可在进程内启动，页面背后的服务端接口就暴露给任何能触发它的调用者。
- 危害边界取决于服务端是否独立鉴权：页面与接口若都只凭客户端入口做限制，则低权限用户、本地恶意应用或未认证环境都可能借导出组件直接操作业务数据；若服务端按会话与角色严格鉴权，则同链退化为“隐藏功能发现/接口暴露”，需结合抓包继续测试越权。

## 触发条件

- 目标 Activity 导出（`exported=true` 或默认导出），且测试者可运行 objection/Frida（root 设备、可调试包或可注入环境）。
- Activity 内业务功能不做登录态/角色/调用方校验，或校验可被跳过。
- 服务端接口缺少独立的身份与功能授权，或仅依赖客户端页面入口作为限制。
- 应用包含内部/管理类功能页（员工信息查询、数据录入、审批等），对攻击者有数据价值。

## 利用步骤

1. 反编译 APK，检查 `AndroidManifest.xml`，列出全部 Activity 及其导出状态与权限声明。
2. 用 objection 注入目标进程，枚举组件：
   ```text
   android hooking list activities
   android hooking get current_activity
   ```
3. 对候选业务 Activity 逐个拉起，观察页面功能：
   ```text
   android intent launch_activity com.example.app.<EmployeeQueryActivity>
   ```
4. 在页面内执行查询/提交等操作并抓包，确认服务端是否直接执行业务逻辑；用低权限账号或未登录状态重复验证授权边界。
5. 记录可未授权触达的功能（员工信息查询、数据新增等）及返回数据作为证据，评估影响面。

## PoC

```text
objection -g com.example.app explore
android hooking list activities
android intent launch_activity com.example.app.<EmployeeQueryActivity>
```

说明：原文通过 objection 遍历导出 Activity，找到员工信息查询页并直接查询数据、成功提交新增数据；objection 命令为其标准用法，本库未复跑。具体类名原文已打码。

## 变体与关联

- 变体（未导出组件）：`exported=false` 只阻止外部 Intent，Frida 在目标进程内构造显式 Intent 仍可启动内部/隐藏 Activity，用于功能发现。
- 变体（其他组件）：导出的 Service/Receiver/ContentProvider 同样可绕过入口限制；Provider 还可导致路径穿越文件读取、SQL 注入。
- 关联：[[mobile-android-exported-activity-unauth-changepassword-phishing]]（导出 Activity 未授权拉起敏感页面用于钓鱼）、[[mobile-android-frida-jump-internal-activity]]（进程内启动未导出 Activity 发现隐藏功能与接口）、[[mobile-android-content-provider-path-traversal-file-read-db-download]]。
- 边界：页面校验登录态/调用方、组件加 signature 权限、服务端对每个操作做身份与角色鉴权时，未授权操作不成立，只剩功能暴露。

## 检测与防御

- 检测：Manifest 中敏感 Activity 导出清单；低权限/未登录状态下页面内查询、提交可执行；服务端日志出现对无角色功能接口的调用。
- 防御：不需要外部访问的组件设 `android:exported="false"`；必须导出时加自定义 signature 权限并校验调用方包名/签名。
- 加固：页面内校验登录态与角色；服务端把功能授权作为最终边界，对每个业务操作独立鉴权，不依赖客户端入口隐藏或页面校验。
