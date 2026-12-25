---
id: web-generic-sqli-dotnet-testpage-verifycode-asmx-update-sqli
title: .NET OA 遗留测试页泄露 TimeStamp/VerifyCode 绕过 asmx 请求校验，RestoreEmail 参数 update 型 SQL 注入
type: scenario
domain: web
path: web/generic/sqli
technique: dotnet-leftover-testpage-signature-oracle-asmx-update-sqli
tags:
- sqli
- dotnet
- aspx
- asmx
- soap
- mssql
- auth-bypass
- test-page
- signature-oracle
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V923
  verified_at: '2026-11-17T20:20:56+08:00'
  notes: 已对照原文与 4 张图核对：asmx 方法清单/RestoreEmail 四参数签名、ILSpy 定位、IsValidRequest 的 MD5(MD5String+TimeStamp) 校验、test.aspx 回显合法 TimeStamp/VerifyCode（图 04 与正文值一致）、update Inbox 拼接 UserGuid/MailGuid 的注入点及 waitfor delay PoC 均与原文一致。修正：原文只说遗留测试页未删除，未说明是否需登录；已将『无需认证/无需登录』的表述收紧为『原文未明确，可能仅需低权限会话』。与既有 asmx SOAP SQLi 卡的差异成立（本卡核心是测试页签名预言机绕过 IsValidRequest），dedup 仅 related，dup-scan 无涉及 pair。非组件卡，affected_versions 留空。未本地复测。
url: /docs/web/generic/sqli/web-generic-sqli-dotnet-testpage-verifycode-asmx-update-sqli/
draft: false
kb_aliases:
- 测试页签名预言机绕过
- VerifyCode 校验绕过
- MD5(MD5String+TimeStamp) 绕过
- asmx RestoreEmail 注入
- .NET OA 邮件模块 SQL 注入
- 遗留 test.aspx 泄露校验码
---

## 一句话结论

.NET OA 邮件模块的 asmx WebService 方法用 `MD5(MD5String + TimeStamp) == VerifyCode` 做统一请求校验，密钥不可知；但生产环境遗留的测试页 `/Test/test.aspx` 会用同一算法生成并直接回显 `TimeStamp` 与 `VerifyCode`，等于一个签名预言机。拿该页面输出的合法签名调用 `RestoreEmail`，即可通过 `IsValidRequest`，随后 `UserGuid`/`MailGuid` 被字符串拼接进 `update Inbox ...` 语句，形成 update 型 SQL 注入（原文以 MSSQL `waitfor delay` 延时确认）。

## 原理

- **aspx 到 DLL 的定位**：aspx 页面的 `<%@ Page ... Inherits="命名空间.类" %>` 指向编译后的类；代码通常在 `bin/*.dll`。两种组织方式：一页对应一个 DLL（按 Inherits 的完整类名找），或整个项目对应一个 DLL（按目录/项目名找，如 `/MailServer/` 对应 `MailServer.dll`），用 ILSpy 反编译后按类名定位方法。
- **asmx 自带方法清单**：访问 `.asmx` 服务页会列出全部 operation 及其示例 SOAP 报文（方法名、命名空间、参数），等于公开的接口文档；`?wsdl` 同样暴露方法签名。
- **统一校验的形状**：本例每个 WebService 方法都带 `TimeStamp`/`VerifyCode` 参数，内部先调用 `IsValidRequest`：`MD5Data(PublicSetting.MD5String + TimeStamp) == VerifyCode`，失败即返回"无效的验证码，您无权访问此服务"。密钥 `MD5String` 在服务端配置中，攻击者不可知，看似无法通过。
- **签名预言机测试页**：`/Test/test.aspx` 的 `Page_Load` 取 `DateTime.Now.Ticks` 作为 TimeStamp，按 `MD5(MD5String + TimeStamp)` 计算 VerifyCode，然后把 `ComposeInterface.aspx?TimeStamp=...&VerifyCode=...&SenderUserGuid=...&SenderName=...` 直接输出到响应。该页面在上线时未被删除，能访问到它的人即可获得**当前时刻**的合法签名对，绕过 `IsValidRequest`（原文未说明该页是否需要登录）。
- **从校验后到注入**：`RestoreEmail(string TimeStamp, string VerifyCode, string UserGuid, string MailGuid)` 通过校验后，用 `string.Concat` 拼接 `update Inbox set Folder='0' where MailGuid='<MailGuid>' and UserGuid='<UserGuid>'` 交 `ExecuteSQLBool` 执行。两个 GUID 参数未参数化，单引号闭合后即可注入；原文用 `waitfor delay '0:0:5'` 做时间盲注验证。
- **为什么成立**：校验用的签名是"服务端秘密 + 攻击者可控时间戳"的 MD5，本应不可伪造；但只要服务端自己提供一个生成/回显该签名的页面，签名就不再具有认证意义。校验通过后的 SQL 拼接则把鉴权绕过直接转化为注入。

## 触发条件

- 目标为 .NET OA/邮件系统，暴露 asmx WebService，方法签名带 `TimeStamp`/`VerifyCode` 之类的动态校验参数；
- 生产环境遗留的测试/调试页面可访问，会生成或回显有效的 `TimeStamp`/`VerifyCode`（或等价的动态签名；原文未明确该页是否需登录）；
- 校验通过后的方法把字符串参数拼接进 SQL（本例为 `update ... where ...` 语句）；
- 后端为 MSSQL（`waitfor delay` 可用）或按实际 DBMS 替换时间盲注/布尔注入载荷；
- asmx 服务页与测试页可访问（原文未明确是否需登录，可能仅需一个低权限会话）；

## 利用步骤

1. 浏览 `/路径/WebService/xxx.asmx` 或 `?wsdl`，记录方法列表、命名空间与示例 SOAP 报文，优先挑带字符串参数的写操作（如 RestoreEmail）。
2. 用 ILSpy 反编译 `bin` 下对应 DLL，定位方法实现，确认校验函数（`IsValidRequest` 的 MD5 公式）与 SQL 拼接点。
3. 在站点中查找遗留测试/调试页（目录爆破 `Test`、`test.aspx`、`demo` 等），确认页面会输出 TimeStamp/VerifyCode；读取当前返回值。
4. 组装 SOAP 请求：填入页面给出的 TimeStamp/VerifyCode，把注入载荷放入 `UserGuid`（或 `MailGuid`）：`string';waitfor delay '0:0:5'--`。
5. 发送并测量响应时间，确认 5 秒延时即注入成功；后续可改为 update 数据篡改、布尔/UNION 取数，或在数据库权限允许时尝试堆叠查询与命令执行。

## PoC

测试页泄露的签名（示例格式）：

```text
ComposeInterface.aspx?TimeStamp=637475525389254815&VerifyCode=727de04ad204d7b00ed1a1ff66943456&SenderUserGuid=...&SenderName=...
```

带注入载荷的 SOAP 请求：

```http
POST /mailserver/WebService/MailWebService.asmx HTTP/1.1
Host: <target>
Content-Type: text/xml; charset=utf-8
SOAPAction: "<target-namespace>/MailWebService/RestoreEmail"

<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <RestoreEmail xmlns="<target-namespace>/MailWebService/">
      <TimeStamp>637475525389254815</TimeStamp>
      <VerifyCode>727de04ad204d7b00ed1a1ff66943456</VerifyCode>
      <UserGuid>string';waitfor delay '0:0:5'--</UserGuid>
      <MailGuid>string</MailGuid>
    </RestoreEmail>
  </soap:Body>
</soap:Envelope>
```

响应延迟约 5 秒即注入成立。

## 变体与关联

- **泛化（签名预言机）**：任何"测试/调试页生成或回显动态签名"的接口都能绕过配套的签名校验，不限于 MD5、不限于 .NET；也可用于绕过前端签名、开放平台签名等。
- **变体（注入点）**：`MailGuid` 同样参与拼接，可替代 `UserGuid` 作为注入点；`update` 型注入可改数据、配合堆叠查询做进一步操作。
- **关联**：[[web-generic-sqli-asmx-soap-param-sqlmap-os-shell]]（asmx SOAP 参数 SQL 注入的通用工作流；本卡补充"接口被动态校验拦截时，如何用遗留测试页取得合法签名"这一前置绕过）。
- **关联**：[[code-analysis-source-audit-dotnet-mvc-ilspy-route-search]]（aspx 的 Inherits 与 bin DLL 对应关系、ILSpy 反编译定位的 .NET 白盒审计方法；本卡的前置审计步骤与其一致）。
- **边界**：测试页被删除/需登录、校验改为服务端会话绑定的一次性 nonce、SQL 已参数化，或数据库不支持 `waitfor`（需换 DBMS 对应延时/布尔载荷）时，对应环节失效。

## 检测与防御

- 生产环境删除或限制所有 Test/调试页面；代码发布流程中禁止遗留生成签名/校验码的页面。
- 查请求校验改用服务端会话/一次性 nonce 或 HMAC+重放窗口，避免"服务端能生成、客户端也能获取"的动态签名。
- 所有 SQL 使用参数化查询，`update ... where` 同样不得拼接。
- 检测：访问 `Test/test.aspx`、`demo` 等遗留页的行为；asmx 请求携带的 TimeStamp/VerifyCode 成对出现且来源 IP 与业务不符；SQL 中出现 `waitfor`、单引号闭合、`--` 注释等特征。
