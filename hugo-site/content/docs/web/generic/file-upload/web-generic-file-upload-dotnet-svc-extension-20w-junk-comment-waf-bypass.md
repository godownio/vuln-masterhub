---
id: web-generic-file-upload-dotnet-svc-extension-20w-junk-comment-waf-bypass
title: 奇安信 WAF 上传检测绕过：.svc 扩展名探测报 500，20 万垃圾字符文件名/注释块耗尽检测资源后 .ashx WebShell 落地
type: scenario
domain: web
path: web/generic/file-upload
technique: qianxin-waf-junk-filename-comment-ashx-webshell-bypass
tags:
- waf-bypass
- file-upload
- dotnet
- ashx
- svc
- garbage-padding
- comment
- webshell
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-23'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1010
  verified_at: '2026-12-09T21:40:55+08:00'
  notes: 已对照原文与图12/13/14/15/16/17核对：奇安信WAF对asp/aspx/ashx/asmx全reset、.svc可传但访问500、20w垃圾字符文件名申请ticket并同名上传、注释块包垃圾+末尾WebHandler返回时间戳.ashx、图17文件管理界面证实执行，均属实；未验证点：WAF资源耗尽机理为原文按响应时间推断，未独立复现。
url: /docs/web/generic/file-upload/web-generic-file-upload-dotnet-svc-extension-20w-junk-comment-waf-bypass/
draft: false
kb_aliases:
- 奇安信 WAF 绕过
- 垃圾字符绕 WAF
- .svc 上传
- 20w 字符绕过
- ashx webshell
- 上传内容检测绕过
---

## 一句话结论

目标站点部署奇安信 WAF 后，上传 `asp/aspx/ashx/asmx/cshtml` 等扩展名会被按「类型+内容」直接连接重置；`svc`（WCF 服务文件）扩展名不在拦截列表、可上传但默认不解析（访问 500）。随后利用上传功能的 ticket 机制把**20 万垃圾字符放进文件名**，并在文件内容里用 `<%-- ...垃圾... --%>` 注释包住垃圾、末尾再放 `.ashx` WebHandler 代码——超大体积消耗 WAF 内存/匹配资源，内容检测被拖垮，`.ashx` 成功落地并可访问执行。

## 原理

- **WAF 拦截行为**：把上传包 Host 换到目标学校后，原样发送直接 `Connection reset`；分别测试 `asp`、`aspx`、`ashx`、`asmx`、`cshtml`（不解析）等扩展名都被重置——WAF 同时做扩展名/类型检测与内容检测。
- **`.svc` 探测**：.NET 平台的 WCF 服务扩展名 `svc` 通常不在 WAF 的上传黑名单中，上传 `test.svc` 成功（响应 `20200518072633532.svc`），但访问返回 500——服务器未把 `.svc` 映射到可执行 handler，说明「能上传」不等于「能执行」，需要回到可解析的 `.ashx`。
- **超大垃圾字符绕过**：上传功能的 ticket 与文件名绑定（见关联卡），所以可以把垃圾字符直接写进**文件名**：先以超长垃圾串 + `.ashx` 作为 `fileName` 申请 ticket，再用**完全相同的超长文件名**上传。原文用了约 20 万（20w）字符。
- **为什么能绕过**：测试发现「内容字符逐渐变大，返回响应时间越长」，证明后端在做逐字节/正则匹配；垃圾数据量足够大时会消耗 WAF 的内存/处理时间（或触发长度截断），使检测无法覆盖到真正的 payload，原始请求被放行。
- **注释包住垃圾，payload 放末尾**：文件内容结构为
  ```
  <%--
  <约 20 万字符垃圾>
  --%>
  <%@ WebHandler Language="C#" class="Handler" %> ... 真正的 shell 代码
  ```
  `<%-- --%>` 是 ASP.NET 服务端注释，服务端编译时忽略其中的垃圾；WAF 看到的是「超大注释块 + 末尾代码」，在资源被耗尽后未命中尾部特征。
- **落地与执行**：上传成功响应返回 `20200518063149165.ashx`（时间戳命名、保留 `.ashx` 扩展名），访问该路径即执行 WebHandler；原文最终取得文件管理界面（File manager），完成服务器控制。
- **危害**：在已拿到后台上传功能的前提下，绕过企业级 WAF 的纵深防御，把任意 `.ashx` 代码落到 Web 目录并执行，等价于后台功能 → 服务器 RCE。

## 触发条件

- 目标为 .NET/IIS 站点，拥有可上传文件的后台功能（原文为闭源大屏管理系统的头像/文件上传）。
- 上传功能采用 ticket/文件名绑定的两步机制，且允许文件名包含超长内容（或可直接控制文件名）。
- 目标前部署奇安信 WAF（或类似按类型+内容检测、且对大请求体检测资源受限的 WAF）。
- 目标 IIS 正常解析 `.ashx`（WebHandler）；`.svc` 未被映射为可执行。

## 利用步骤

1. 确认 WAF：上传 `test.ashx`/`test.aspx` 等被 `Connection reset`；换 `.svc` 可上传但访问 500。
2. 观察检测耗时：逐步增大上传内容/文件名长度，响应时间随体积增长，确认后端在做内容匹配。
3. 构造超长文件名：`<20 万字符垃圾>.ashx`（原文约 20w），调用 ticket 接口 `{"fileName":"<垃圾>.ashx"}` 领取 ticket。
4. 构造文件内容：
   ```text
   <%--
   <同一批 20 万字符垃圾>
   --%>
   <%@ WebHandler Language="C#" class="Handler" %> ... shell 代码
   ```
5. 上传：`fileToUpload` 文件名与 ticket 完全一致（超长垃圾名 + `.ashx`），内容为第 4 步；WAF 检测被大体积拖垮，返回 `20200518063149165.ashx` 类时间戳文件名。
6. 访问 `http://target/<上传目录>/20200518063149165.ashx`，WebHandler 执行，取得 WebShell/文件管理。

## PoC

```text
文件名（约 20 万字符，尾部 .ashx）：
tsdsadaestsdsadaestsdsadaestsdsadaestsdsadaestsdsadaestsdsadaestsdsadaestsdsadaest...（省略）...sadaestsdsadaest.ashx
```

```text
文件内容结构：
<%--
<约 20 万字符垃圾>
--%>
<%@ WebHandler Language="C#" class="Handler" %>
using System; using System.Web;
public class Handler : IHttpHandler {
  public void ProcessRequest(HttpContext context) {
    context.Response.ContentType = "text/plain";
    context.Response.Write("ok");
  }
  public bool IsReusable { get { return false; } }
}
```

```http
POST /<ticket 接口> HTTP/1.1
Content-Type: application/json

{"fileName":"<20 万字符垃圾>.ashx"}
```

```http
POST /<上传接口> HTTP/1.1
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryX

（fileToUpload 的 filename 与 ticket 文件名完全相同，内容为上面的注释+WebHandler）
```

响应返回 `20200518063149165.ashx`，访问执行。

## 变体与关联

- 变体：`.svc` 在某些站点已注册 WCF 处理程序时可直接执行；原文因 500 改为 `.ashx` 落地。
- 变体：垃圾字符可放在文件名、内容注释或两者；体积可按目标 WAF 的请求体上限调整（原文 20w；同类 PHP 案例常用 30w 放在 filename）。
- 关联：[[web-generic-file-upload-dotnet-ticket-filename-binding-ashx-webshell]]（同文章：ticket 与文件名绑定的上传绕过，是有 WAF 时的前置）；[[web-generic-file-upload-content-waf-shorttag-junkfilename-comment-eval-phpinput]]（PHP 场景的垃圾字符+注释绕 WAF，原理同源、语言/马不同）。
- 边界：WAF 升级到能对大体积做截断+尾部检测、或站点把上传目录设为不可执行后失效；`.ashx` 未注册时同样不解析。

## 检测与防御

- 防御：上传目录禁止脚本执行（IIS 请求筛选/处理程序映射），上传文件统一重命名且不带可执行扩展名；使用服务端扩展名白名单而不是黑名单。
- 防御：WAF 侧对超大文件名/超大 multipart 字段直接拒绝或限长，对上传内容做流式检测（不要一次性加载），避免内存耗尽型绕过；定期更新 WAF 规则。
- 检测：multipart 出现异常超长 filename、文件名包含大量重复字符；上传接口收到远超业务大小的请求体；Web 日志访问上传目录下时间戳命名的 `.ashx/.aspx` 返回 200。
- 检测：先申请 ticket 再上传、文件名含 `.ashx` 等可执行扩展名的行为审计。
