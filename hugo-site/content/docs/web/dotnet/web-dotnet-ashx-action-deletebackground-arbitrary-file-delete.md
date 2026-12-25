---
id: web-dotnet-ashx-action-deletebackground-arbitrary-file-delete
title: .NET ashx 动作分发未授权任意文件删除：deleteBackground 直接 File.Delete(Request[name])
type: scenario
domain: web
path: web/dotnet
technique: dotnet-ashx-action-dispatcher-arbitrary-file-delete
tags:
- dotnet
- aspnet
- ashx
- ihttphandler
- arbitrary-file-delete
- unauth
- file-delete
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V922
  verified_at: '2026-11-17T19:41:45+08:00'
  notes: 已对照原文与12张图核对。修正：deleteBackground 源码 s="1" 初始、仅 catch 置 "0"，文件不存在也返回 1，原稿误写为'删除成功1/失败0、不存在返回0'，已改为'1 仅表示未抛异常，0 表示删除过程抛异常'并同步步骤与 PoC；'未登录'改为原文'前台传值'依据的表述。Request[name]→File.Exists→File.Delete 与图 03 一致；图 04 显示 ProcessRequest 按 action ComputeStringHash 分发且该段无鉴权。原文未实测未登录访问。另：worker notes 中 09/10/11 图号映射与内容有偏差（09 实为 AjaxMethod getEmpByName、10 为 upper(LoginUser) 报错、11 为 initpwd 代码），卡片正文未受影响。
url: /docs/web/dotnet/web-dotnet-ashx-action-deletebackground-arbitrary-file-delete/
draft: false
kb_aliases:
- ashx 任意文件删除
- deleteBackground 任意删除
- .NET IHttpHandler 任意文件删除
- upload.ashx 文件删除
---

## 一句话结论

某 .NET 协同办公系统的 `Ajax/upload.ashx` 在 `ProcessRequest` 中按请求的 `action` 分发到不同内部方法，其中 `deleteBackground` 直接取 `context.Request["name"]` 作为路径，`File.Exists` 判断后 `File.Delete` 删除；该方法内没有任何会话/token 校验与路径白名单（原文称可直接从前台传值触发），可删除应用池账号有权删除的任意文件。

## 原理

- `upload.ashx` 是 WebHandler（`<%@ WebHandler ... Class=...Ajax.upload %>`），业务逻辑在 bin 目录同名 DLL 的 `upload` 类中；用 ILSpy 反编译可看到 `ProcessRequest` 读取 `context.Request["action"]`，用 `ComputeStringHash` 生成哈希后 switch 到 `uploadMain`、`showNormalImageUrl`、`deleteBackground` 等分支。
- `deleteBackground(HttpContext context)` 的实现等价于：
  `string path = context.Request["name"]; if (File.Exists(path)) { File.Delete(path); } context.Response.Write(s);`
  参数直接作为文件系统路径，没有 `Path.GetFullPath` 限制、没有目录白名单、没有会话或 token 校验。
- 该分支代码中没有会话/token 或角色校验（原文称可直接前台传值），访问 handler 即可触发。响应 `s` 初始为 `1`，仅当 `File.Exists`/`File.Delete` 过程中抛异常时 catch 才置 `0`；路径不存在时同样返回 `1`，所以 `1` 只表示未抛异常，不能单独证明删除成功。
- 危害：删除 `web.config`、站点 DLL、上传目录、日志或数据库文件等，造成站点瘫痪或破坏取证；配合同系统 SQL 注入回显的绝对路径（错误页常见）可直接定位要删的文件。
- 与文件上传 handler 组合时，还可以删除被占用的旧文件、配置文件后触发重装/绕过，但核心仍是“未授权路径可控的删除”。

## 触发条件

- 目标使用该 .NET 协同办公系统，`Ajax/upload.ashx` 可从外部访问。
- 运行账号对目标文件有删除权限（IIS 应用池账号常见对站点目录可写）。
- 已知目标路径（相对路径相对进程工作目录；绝对路径更直接）。

## 利用步骤

1. 直接请求 handler，确认 `action` 分发可用：`action=deleteBackground&name=<任意路径>` 通常返回 `1`（只有删除过程抛异常才返回 `0`），可据此确认 handler 可达。
2. 先创建/确认一个可删文件（如上传一个测试文件到上传目录），用相对或绝对路径请求删除。
3. 删除后重新访问文件确认其已消失（响应 `1` 只代表未抛异常）；再用错误页/注入/配置泄露得到的绝对路径删除关键文件（web.config、bin 下 DLL、日志等）。
4. 若需扩大影响，结合任意文件上传重新写入 webshell 或配置文件。

## PoC

```http
POST /Ajax/upload.ashx HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

action=deleteBackground&name=D:\inetpub\wwwroot\App_Data\test.txt
```

```text
响应 1：未抛异常（文件存在则已执行删除；文件不存在也返回 1）
响应 0：删除过程抛异常（权限不足、文件被占用、路径非法等）
（原文称可直接前台传值触发；截图中该分支无会话/token 校验，实际可达性按目标确认）
```

## 变体与关联

- 同 handler 的其他 action（如上传、下载、图片读取）存在独立问题：下载参数可 SQL 注入、图片查询参数可注入，见同系统的参数拼接注入卡。
- 若 `name` 只能相对路径，仍可删除站点内任意可写文件；若应用池以高权限运行，可删除系统目录下的可写文件。
- 与 [[web-dotnet-ashx-upload-query-filename-path-arbitrary-write]] 同属“ashx Handler 直接信任 Request 参数”的家族，一个写文件一个删文件。

## 检测与防御

- handler 内所有操作先做统一鉴权（session/token），删除类操作要求管理员权限并记录操作者。
- 路径参数使用白名单目录 + `Path.GetFullPath` 校验，禁止绝对路径与 `..`；只允许删除上传目录内由当前用户创建的文件。
- 以最小权限运行应用池，站点目录与系统目录对应用池账号只读；关键文件加 ACL 保护。
- 监控 IIS 日志中对 `upload.ashx` 且带 `action=deleteBackground` 的请求，以及文件系统删除事件；保留备份以便恢复。
