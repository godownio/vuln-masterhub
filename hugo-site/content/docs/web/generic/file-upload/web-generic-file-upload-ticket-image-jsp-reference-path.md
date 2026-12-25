---
id: web-generic-file-upload-ticket-image-jsp-reference-path
title: 工单图片上传不校验扩展名且响应只回传文件 ID：借引用附件的业务接口定位 JSP 落地路径 GetShell
type: scenario
domain: web
path: web/generic/file-upload
technique: ticket-image-upload-jsp-reference-path-discovery
tags:
- web
- file-upload
- webshell
- jsp
- image-upload
- path-discovery
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1197
  verified_at: '2026-12-13T23:55:46+08:00'
  notes: 已对照原文与图片07-12核对，登记问题表单上传imageData、filename=cmd1.jsp保留扩展名、响应仅回传文件ID、经引用附件接口取得xsPicture哈希jsp路径并执行文件管理器，流程与原文一致；产品版本原文未给出，未设affected_versions
url: /docs/web/generic/file-upload/web-generic-file-upload-ticket-image-jsp-reference-path/
draft: false
kb_aliases:
- 客服工单上传 getshell
- imageData 上传 JSP
- 上传不回显路径定位
- xsPicture 路径
- 图片上传保留扩展名
- 引用附件接口找木马路径
---

## 一句话结论

客服机器人转“人工核查”后进入“登记问题”工单，上传图片的 multipart 接口只按 Content-Type（`image/jpeg`）判断、保留原始文件名扩展名，`filename="cmd1.jsp"` 上传成功但响应只回传一个不透明的文件 ID（`data` 字段）而不回显路径；提交工单后，在“与我相关的问题”/案例详情等引用附件的业务接口响应里能看到 `xsPicture/<32位hex>.jsp` 形式的真实落地路径，访问该 URL 即由中间件解析执行 JSP 文件管理器木马，拿下服务器。

## 原理

- **上传校验只信 Content-Type、扩展名原样保留**：抓包把图片字段 `imageData` 的文件名改为 `cmd1.jsp`、Content-Type 保持 `image/jpeg`，服务端接受并返回 `{"msg":"上传成功","data":"Ask...","status":"success"}`——说明服务端没有扩展名白名单/魔数校验，且落盘时保留 `.jsp`。
- **响应隐藏路径不构成障碍**：上传响应只给内部文件 ID，但同一业务的其它接口会引用该附件：工单/问题详情、案例展示、“与我相关的问题”等页面在渲染附件图片时返回带存储路径的 JSON/HTML（原文抓到 `xsPicture/51ae7d...afd8.jsp`、`picture/Pic10f85...5283.png` 两种形态）。存储路径 = 固定目录前缀 + 哈希文件名 + 原扩展名。
- **为什么能执行**：文件落在 Web 中间件（Tomcat）可访问目录内，`.jsp` 被当作 JSP 编译执行；上传的文件管理器木马随后可直接浏览目录、执行命令。
- **信任边界画错**：开发者认为“这是图片上传”，只在前端/Content-Type 层做限制；存储层不重命名、不校验后缀，输出层又把内部存储路径暴露给业务接口，两步叠加形成任意脚本上传。
- **不出网主机的工具选择**：原文目标主机不出网，依赖反向连接/回连的 WebShell 管理端连接失败；改用仅通过 HTTP POST 与服务端交互的传统一句话管理端即可正常执行命令（原文以“2007 年的工具”指代，未点名）。

## 触发条件

- 目标应用有工单/客服/反馈类图片上传点（本例为聊天机器人转人工后的“登记问题”表单），上传接口按 Content-Type 或前端校验判断图片、保留原始扩展名。
- 上传目录位于 Web 可访问路径且允许脚本解析（Tomcat 下 `.jsp` 可执行）。
- 业务存在引用附件的接口（工单详情、案例、消息记录），可从中取得落地路径或路径规律。
- 能提交工单（原文使用测试账号；若接口未鉴权则可匿名）。
- 目标主机可不出网：需使用仅依赖 HTTP 请求的管理端，反向连接型客户端不可用。

## 利用步骤

1. 在客服机器人对话中输入“找不到问题”等触发“人工核查”，进入“登记问题”表单，正常上传一张图片并抓包，确认字段名（`imageData`）与请求格式。
2. 把文件名改为 `cmd1.jsp`、Content-Type 保持 `image/jpeg`，正文放 JSP 文件管理器/一句话木马，重放上传；响应只返回 `data` 文件 ID 时记录该 ID。
3. 提交工单后访问“与我相关的问题”/问题详情/案例页，抓包查找引用该附件的响应，得到形如 `xsPicture/<32位hex>.jsp` 的落地 URL（或从中归纳目录前缀与命名规律）。
4. 访问该 URL，确认 JSP 被解析（出现文件管理器界面或命令回显）；若主机不出网，用仅走 HTTP POST 的管理端连接。
5. 以 Web 用户权限浏览目录、读取配置与凭据，继续内网信息搜集。

## PoC

```http
POST /<upload-endpoint> HTTP/1.1
Host: target
Cookie: <会话>
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryx

------WebKitFormBoundaryx
Content-Disposition: form-data; name="imageData"; filename="cmd1.jsp"
Content-Type: image/jpeg

<%@ page import="java.util.*,java.io.*" %><% /* 文件管理器/一句话木马内容 */ %>
------WebKitFormBoundaryx--
```

```text
响应（只回传文件 ID，不回显路径）：
{"msg":"上传成功","data":"Ask90f05c816ceb402bbdba7d9a732a1601","status":"success"}

工单/附件引用接口中暴露的落地路径（示例形态）：
xsPicture/51ae7d59e69849c69ea35c51f327afd8.jsp
```

## 变体与关联

- 变体：路径哈希若不可直接获得，可结合“引用接口泄露的命名规律 + 时间/序号枚举”定位；若响应回显路径则直接访问，无需二次查找。
- 关联：[[web-generic-file-upload-news-publish-jsp-no-suffix-check-homedir-img-src-path]]（同为“图片上传只查 Content-Type + 路径不回显”，但其靠首页 img src 取目录前缀再拼原始文件名；本卡的差异是服务端哈希重命名、响应仅回传文件 ID，必须从引用附件的业务接口取含哈希的完整路径）；[[web-generic-file-upload-blind-timestamp-filename-bruteforce]]（无回显时按时间戳命名规律爆破文件名）；[[web-generic-file-upload-date-md5-filename-size-path-prediction]]（按日期/md5/大小预测路径）；[[web-generic-file-upload-dotnet-mvc-api-unauth-aspx-guid-path]]（响应回显 GUID 路径的反例）；[[web-generic-file-upload-content-type-trust-bypass]]（只信 Content-Type 的上传校验缺陷）。
- 边界：服务端校验魔数/扩展名白名单、落盘重命名为不可执行后缀、上传目录禁止脚本解析、附件引用接口不暴露路径且命名随机不可枚举时失效。

## 检测与防御

- 检测：multipart 上传中出现 `filename="*.jsp"`/`*.php` 等脚本后缀而 Content-Type 为图片；响应 JSON 的 data 字段与后续 `xsPicture/*.jsp` 访问相关联；Web 目录出现非图片内容的 `.jsp` 文件；文件管理器类请求特征。
- 防御：上传校验同时检查扩展名白名单、Content-Type 与文件魔数，落盘时重命名为随机不可执行后缀；上传目录移出 Web 根或禁止脚本解析；附件访问走鉴权代理而非直接暴露真实路径；对上传点做鉴权与频率限制。
