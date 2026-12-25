---
id: web-generic-file-upload-weaver-ecology-common-ctrl-css-filter-bypass-service-checkapp-zip-upload
title: 泛微 e-cology weaver.common.Ctrl 静态资源后缀白名单绕过：URI 以 .css/.cur 结尾跳过 SecurityRuleQX20 校验，反射调用 Service_CheckApp.validateApp 将请求体 ZIP 解压写文件
type: scenario
domain: web
path: web/generic/file-upload
technique: weaver-common-ctrl-suffix-filter-bypass-zip-upload
tags:
- weaver
- ecology
- oa
- file-upload
- auth-bypass
- filter-bypass
- zip
- zip-slip
- java
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V907
  verified_at: '2026-11-17T15:10:40+08:00'
  notes: 已对照原文全文与15张截图核对：.css 返回200/无后缀403（img/01/02）、SecurityRuleQX20 条件 weaver+common+(ctrl|downloadservlet) 与登录校验（img/03/04,10）、SecurityFilter 映射/*与 SecurityMain.process 反射调用（img/05-08）、doPost arg0/arg1 doInvoke（img/12）、validateApp 取 getInputStream 写 cloudstore/libs4java/tempFile/app.zip 并 decompress 到 tempFile/app/（img/13-15）均一致；.cur 同样200（img/11）。未验证点：原文未给受影响版本区间、未演示最终WebShell落地（卡内已标 confidence medium），PoC 未在本机复跑；frontmatter 无 sources/source_url；dedup 仅 related 不同链，dup-scan 无涉及本卡 pair。
url: /docs/web/generic/file-upload/web-generic-file-upload-weaver-ecology-common-ctrl-css-filter-bypass-service-checkapp-zip-upload/
draft: false
kb_aliases:
- weaver.common.Ctrl
- Service_CheckApp
- validateApp
- SecurityRuleQX20
- weaver.filter.SecurityFilter
- .css 绕过安全过滤器
- 泛微 OA 前台任意文件上传
- com.cloudstore.api.service.Service_CheckApp
---

## 一句话结论

泛微 e-cology 的全局安全过滤器 `weaver.filter.SecurityFilter` 经 `weaver.security.filter.SecurityMain.process` 处理请求时，只要请求 URI（小写后）以 `.cur`、`.ico`、`.css`、`.png`、`.jpg`、`.gif` 结尾就直接 `chain.doFilter` 放行、不执行包含登录校验的 `weaver.security.rules.SecurityRuleQX20` 规则；因此未登录请求 `/weaver/weaver.common.Ctrl/.css?arg0=com.cloudstore.api.service.Service_CheckApp&arg1=validateApp` 返回 200（去掉 `.css` 则 403），并进入 `weaver.common.Ctrl` 的 `doInvoke` 反射调度，调用 `Service_CheckApp.validateApp` 把请求体当作 ZIP 写入 `cloudstore/libs4java/tempFile/app.zip` 后解压到 `tempFile/app/`，形成前台未授权文件上传（ZIP entry 名参与拼接解压路径，可借 `../` 跳出目录）。

## 原理

- **全局过滤器与安全规则**：`web.xml` 把 `weaver.filter.SecurityFilter` 映射到 `/*`；`doFilterInternal` 动态加载 `weaver.security.filter.SecurityMain` 并反射调用其 `process(request,response,chain)`。系统启动时 `SecurityCore` 加载全部防护规则类，其中 `SecurityRuleQX20` 负责拦截敏感入口。
- **SecurityRuleQX20 的拦截面**：该规则的 `validate` 在路径含 `weaver` + `common` +（`ctrl` 或 `downloadservlet`）且请求无登录会话时，记录 `Xss(Validate failed[Not Login]) validateClass=weaver.security.rules.SecurityRuleQX20` 并返回 false，最终表现为 403（`/weaver/weaver.common.Ctrl/` 直接访问即被拦）。
- **后缀白名单绕过**：`SecurityMain.process` 中 `str2 = request.getRequestURI(); str2.toLowerCase()` 后，若 `endsWith(".cur") || endsWith(".ico") || endsWith(".css") || endsWith(".png") || endsWith(".jpg") || endsWith(".gif")`，则不做规则校验，只补 `Server` 响应头并直接 `chain.doFilter` 进入后续链。把敏感路径写成 `/weaver/weaver.common.Ctrl/.css`（容器仍路由到 `weaver.common.Ctrl`）即可跳过 QX20；`.cur` 等其余后缀同样有效。这也是很多「静态资源后缀放行」类过滤器通病：用原始 URI 的后缀做白名单，而不是规范化后的路由。
- **任意类/方法调用入口**：`weaver.common.Ctrl` 的 `doPost` 读取参数 `arg0`（类名）、`arg1`（方法名），把 request/response 放入参数数组后调用 `StringUtil.doInvoke(arg0, arg1, args)` 反射执行——`arg0`/`arg1` 完全由前端控制，等于一个未授权的反射调度器。
- **Service_CheckApp.validateApp 的文件写入**：`com.cloudstore.api.service.Service_CheckApp.validateApp` 取 `request.getInputStream()`，用 `createLocalApp` 把请求体流原样写为 `getRealPath("cloudstore/libs4java")/tempFile/app.zip`，再调用 `decompress(new File(tempFile/app.zip), tempFile/app/)`：遍历 `ZipFile` 的 entry，`var8 = 解压目录 + entry.getName().replaceAll("\\*","/")`，对每个 entry 建父目录并 `FileOutputStream(var8)` 写入。entry 名中的 `../` 未被过滤，可把内容写到 `tempFile/app/` 之外（ZIP Slip），内容与扩展名均由攻击者决定，构成未授权任意文件写/上传原语。
- **影响链**：未认证 → 后缀绕过过滤器 → 反射调度 → ZIP 落盘并解压到 Web 目录下的可写路径（默认 `cloudstore/libs4java/tempFile/`），配合 `../` 或后续安装逻辑可进一步向可执行目录投放脚本；原文只分析到解压写文件，未演示最终 WebShell 落地。

## 触发条件

- 目标为使用该 `SecurityFilter`/`SecurityMain` 实现的泛微 e-cology 版本（原文未标注具体版本号/区间），且 `Service_CheckApp` 类存在于 classpath。
- `/weaver/weaver.common.Ctrl` 路由可从外网访问。
- 请求 URI 以 `.css`（或 `.cur/.ico/.png/.jpg/.gif`）结尾，即可跳过安全规则校验。
- Web 进程对 `cloudstore/libs4java/tempFile/` 有写权限（默认存在且可写）。

## 利用步骤

1. 基线确认：直接请求 `/weaver/weaver.common.Ctrl/?arg0=com.cloudstore.api.service.Service_CheckApp&arg1=validateApp` 得到 403，触发日志 `SecurityRuleQX20 ... Validate failed[Not Login]`。
2. 后缀绕过：改为 `/weaver/weaver.common.Ctrl/.css?arg0=com.cloudstore.api.service.Service_CheckApp&arg1=validateApp`，返回 200；换 `.cur` 同样 200，确认是后缀白名单放行。
3. 构造恶意 ZIP（`app.zip`）：按目标路径写入 JSP/脚本文件；如需跳出解压目录，entry 名使用 `../` 序列。
4. 把 ZIP 作为请求体 POST 到带 `.css` 的接口，`arg0=com.cloudstore.api.service.Service_CheckApp`、`arg1=validateApp`。
5. 服务端把请求体保存为 `cloudstore/libs4java/tempFile/app.zip` 并解压到 `tempFile/app/`，entry 内容落到目标路径；访问/触发写入的脚本完成后续利用（原文未演示最终落地，实际路径需按版本与环境验证）。

## PoC

```http
# 1) 基线：无后缀被 SecurityRuleQX20 拦截
GET /weaver/weaver.common.Ctrl/?arg0=com.cloudstore.api.service.Service_CheckApp&arg1=validateApp HTTP/1.1
Host: target
# → HTTP/1.1 403 Forbidden（日志 SecurityRuleQX20 Validate failed[Not Login]）

# 2) 后缀白名单绕过
GET /weaver/weaver.common.Ctrl/.css?arg0=com.cloudstore.api.service.Service_CheckApp&arg1=validateApp HTTP/1.1
Host: target
# → HTTP/1.1 200 OK（Content-Length: 0）
```

```http
# 3) 上传 ZIP：请求体即 app.zip（entry 名可控，可用 ../ 跳出 tempFile/app/）
POST /weaver/weaver.common.Ctrl/.css?arg0=com.cloudstore.api.service.Service_CheckApp&arg1=validateApp HTTP/1.1
Host: target
Content-Type: application/octet-stream
Content-Length: <zip 长度>

<ZIP 字节流>
```

说明：`validateApp` 直接把输入流写成 `app.zip` 再解压；原文分析止于解压写文件（任意文件上传原语），未给出完整 WebShell 路径与复现截图，最终危害需按目标环境验证。

## 变体与关联

- **后缀变体**：`.cur/.ico/.png/.jpg/.gif` 与 `.css` 同一白名单逻辑；其它使用「原始 URI 后缀判断静态资源」的过滤器同理，可用 [[web-generic-auth-403-resource-suffix-path-dictionary-bypass]] 的字典系统化测试。
- **反射调度变体**：`weaver.common.Ctrl` 的 `arg0`/`arg1` 可指向 classpath 中任意可调用类/方法，`Service_CheckApp` 只是文中一例；审计其它 `arg0` 可用类可扩展攻击面。
- **写入变体**：`decompress` 不校验 entry 名，属典型 ZIP Slip，参见 [[web-generic-file-upload-zip-slip-webshell-write]] 与 [[web-generic-file-upload-archive-symlink-extract-read-write]]；同产品的其它上传入口见 [[web-generic-file-upload-weaver-eoffice-uploadfile-logo-arbitrary-file-upload]]、[[web-generic-file-upload-weaver-ebridge-multipart-name-overwrite-jsp]]。
- **边界**：安全过滤器若在规范化后的路由上判断后缀、或对 `weaver.common.Ctrl` 单独加固，此绕过失效；解压目录不可写或 `tempFile` 被移除时写入失败。

## 检测与防御

- **检测**：请求 URI 在敏感路径后追加 `.css/.cur/.ico/.png/.jpg/.gif`；`/weaver/weaver.common.Ctrl/` 出现未登录访问及 `arg0=com.cloudstore.api.service.Service_CheckApp`；Web 目录 `cloudstore/libs4java/tempFile/` 出现新的 zip 与解压文件；同一来源 403 后紧跟 200 的请求对比。
- **防御**：升级到修复版本；安全过滤器改为基于规范化后的路由/后缀判断，静态资源白名单不要放行动态接口；对 `weaver.common.Ctrl` 的 `arg0`/`arg1` 做类与方法白名单；限制 `tempFile` 目录不可执行并清理；ZIP 解压校验 entry 名（拒绝 `..`、绝对路径）并限定解压目录。
