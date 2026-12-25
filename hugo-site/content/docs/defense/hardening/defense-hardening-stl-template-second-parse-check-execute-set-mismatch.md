---
id: defense-hardening-stl-template-second-parse-check-execute-set-mismatch
title: 模板引擎二次解析类注入的收敛：签名与 SQL 黑名单只覆盖 template，拼接后的 ajaxDivId 却被再次 ParseAsync 当模板执行——校验集必须覆盖执行集
type: scenario
domain: defense
path: defense/hardening
technique: template-second-parse-check-execute-set-mismatch-hardening
tags:
- hardening
- sqli
- template-injection
- dotnet
- stl-template
- second-parse
- whitelist
- parameterization
- least-privilege
- siteserver
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1547
  verified_at: '2026-12-25T19:01:24+08:00'
  notes: 已对照原文核对：签名/黑名单只覆盖 template、ajaxDivId 只过 HTML 清洗却进第二次 ParseAsync 的检查集≠执行集缺口，同族 dynamic/pagecontents/more 对照，DES 截 8 位+固定 IV+HMAC-SHA256 签名（同源截图），边界清单（实体不含花括号、单引号限制定界、type 非空、page 范围、isDefaultDisplay、pageNum 覆盖、byte[] 列异常注释回显写 ErrorLog）均与原文一致；修复方案为原文推断性加固（卡中已注明未实测）。未在本机复跑。
url: /docs/defense/hardening/defense-hardening-stl-template-second-parse-check-execute-set-mismatch/
draft: false
kb_aliases:
- STL 模板二次解析加固
- 检查集与执行集不一致
- 二次 ParseAsync 风险
- ajaxDivId 白名单
- IsSqlBlocked 覆盖所有参数
- 签名只保完整性不保安全
- FilterXss 不是 SQL 过滤
- 模板拼接后再解析加固
---

## 一句话结论

对「先做完整性/内容检查 → 拼接字符串 → 把拼接结果整体重新解析」的模板管线，单靠签名或入口黑名单不够：**校验必须覆盖最终进入解析器的字符串**（SiteServer CMS `/api/stl/actions/search` 中 `IsSqlBlocked(template)` 只查了 `template`，`ajaxDivId` 仅过 HTML 清洗 `FilterXss`，却在第二次 `ParseAsync(pagedBuilder)` 里被当模板解析成 `{stl:sqlContent ...}` 执行；同族 dynamic/pagecontents 的检查对象与执行对象是同一份所以没洞）。落地四层：① 不对拼接结果做二次解析，或先把插值内容 HTML/STL 转义为纯文本；② 校验集覆盖执行集：把 `ajaxDivId` 等拼接回模板的字段一并送进 `IsSqlBlocked`（其 `params string[]` 本来就支持多段）并做格式白名单（如 `^e_[0-9a-f]+$`），不能只靠 `FilterXss`；③ 模板引擎最小权限：匿名渲染禁用/限制 `stl:sqlContent`/`stl:sqlContents`/`stl:pageSqlContents`/`stl:include`/`stl:file`，`DatabaseManager.GetString` 不走 `ExecuteScalar<string>(sqlString)` 拼接、数据库账号只读最小权限；④ `Stl:AllowSqlInDynamic` 保持关闭，并配 WAF、日志/ErrorLog 与响应异常注释监控。

## 原理

- **缺口在哪**：控制器先 `VerifiedDecrypt(request.Template)` + `IsSqlBlocked(template)` 才放行；`ajaxDivId` 只 `StringUtils.FilterXss`（HtmlSanitizer 标签/属性/协议白名单——`e_x{stl:sqlContent queryString="select version()" type="x"}` 没有 `<`、没有标签、没有事件属性，进出一致）。之后 `GetClickStringInSearchPage` 把它插值成 `stlRedirect{ajaxDivId}({index})` → `ToAttributesString` 把 `"` 换成 `'` 后写进 `onclick` 属性 → `pagedBuilder` → `await _parseManager.ParseAsync(pagedBuilder, string.Empty, false)`：`ReplaceStlElementsAsync`（扫 `<stl:...>`）+ `ReplaceStlEntitiesAsync`（正则 `\{stl:[^{}]*\}`）把 `{stl:sqlContent queryString='select version()' type='x'}` 抽成实体 → `Trim(' ','{','}')` 补尖括号变回元素 → 查元素字典 `StlSqlContent.ParseAsync` → `queryString` 属性经 `ReplaceStlEntitiesForAttributeValueAsync` 后直接 `connection.ExecuteScalar<string>(sqlString)`（无参数化）。**「校验集」只有 template，「执行集」是二次解析的 pagedBuilder（含 ajaxDivId），交集只有 template 自己，ajaxDivId 根本不在校验集里**——只给 template 加过滤/黑名单改不动这条链。
- **同族接口对照（同套解析器）**：`/api/stl/actions/dynamic`（`template = StlDynamic.GetDynamicInfo(...request.Value...).YesTemplate`，同一 template 过 `IsSqlBlocked` 后 `ParseDynamicAsync`）、`/api/stl/actions/pagecontents`（`VerifiedDecrypt(request.StlPageContentsElement)`、同一份 `IsSqlBlocked`、同一份 `ParseAsync`）、`/api/stl/actions/more`（search 的复制版但没有 ajaxDivId）——它们的检查对象与执行对象是同一份；`search` 多出的 `ajaxDivId` 既不参与签名/解密，也不进黑名单，却照样进了解析器。这说明开发方知道二次解析有风险（`IsSqlBlocked` 就是为此写的），只是漏了 search 这个参数。
- **为什么签名与加密不算防线**：`template` 是服务端签名（HMAC-SHA256，key=`SHA256("sscms-stl-sign:"+SecurityKey)`，`.` 分隔 64 位 hex 签名，`FixedTimeEquals` 校验）再 DES 加密（key 截 8 字符、IV 固定、base64 后 `+`/`=`/`&`/`?`/`'`/`/` 替换成 `0add0` 等标记、末尾 `0secret0`）的字符串；它防改不防拿——检索页 HTML 里 `var parameters = {...}` 明文发给每个访客，原样抄一次即可重放，不需要登录/爆破。
- **其它易漏点（审计清单）**：
  - `IsSqlBlocked` 用的是文本正则 `@stl:\s*(page)?sql\s*contents?\b`（IgnoreCase），对拼接后新生成的标签无能为力；配置 `Stl:AllowSqlInDynamic=true` 会让检查整体失效（`pageSqlContents` 分支也放开）。
  - `GetStlLabels` 把元素和实体混在同一列表，但 `IsStlElementExists` 只匹配 `<` 开头（`{stl:pageContents}` 不算），这决定默认模板（yes.html 有 `<stl:pageContents>`/`<stl:pageItems>`/`<stl:pageItem type="PageNavigation">`）才可触发；改过模板删掉分页标签的站点不成立。
  - 工具类里已有 `FilterSqlAndXss`（先 `Utilities.FilterSql` 再 XSS），控制器只用了 `FilterXss`。
  - 该漏洞的边界（修复后回归用）：`[^{}]*` 令实体不能含 `{}`；`ToAttributesString` 把 `"` 换 `'` 后属性单引号定界，SQL 里不能再有单引号（只能用 `CHAR()`）；`type` 必须非空走字符串分支、为空走 `GetRows` 返回对象；`page` 需落在 `[0, pageCount-1]`；`word` 空时必须 `isDefaultDisplay: true`；`pageNum>0` 覆盖模板的 22；`ExecuteScalar<string>` 对 `byte[]` 列抛 `InvalidCastException`（异常会以 `<!-- stl:sqlcontent error: ... -->` 注释回显并写 `ErrorLog`）。
- **修复验证数据/回归点**：用同一请求 JSON 复测——`ajaxDivId` 里含 `{stl:sqlContent ...}` / `{stl:include file=/index.html}` 应被拒或不再被解析（响应无 `stlRedirecte_x8.0.45`）；`e_<hex>` 正常值仍 200 且分页按钮正常；`IsSqlBlocked` 传 `template, ajaxDivId` 两段时 `stl:sqlContent` 命中；保持 `Stl:AllowSqlInDynamic=false`；`ErrorLog` 不再新增 `stl:sqlcontent` 异常。

## 触发条件

- 使用 STL/模板引擎、会把用户可控字段拼接回模板字符串并在之后再次 `ParseAsync`/重新渲染的应用（SiteServer CMS `/api/stl/actions/search` 已证实；同类「先检查后拼接再解析」的模板/SSTI 管线同样适用）。
- 需要审计或加固「签名 + 黑名单 + 二次解析」组合、或排查 `IsSqlBlocked`/`FilterXss` 调用点覆盖范围遗漏的系统。

## 利用步骤

1. **画数据流清单**：列出所有最终进入 `ParseAsync`/`ParseStlElements`/`ParseStlEntities` 的字符串来源（`template`、`ajaxDivId`、`word`、`type`…），标出 checked 与 executed 的交集/差集（本例 search 差集 = `{ajaxDivId}`）；对照同族接口（dynamic/pagecontents/more）确认差集只出现在哪。
2. **入口紧急补**：`ajaxDivId` 按真实形态做严格白名单（`^e_[0-9a-f]+$`），含 `{`/`}`/`stl:`/`<` 直接拒绝；同时把 `ajaxDivId` 作为第二段传进 `IsSqlBlocked(HttpContext.RequestServices, template, ajaxDivId)`（`params string[]` 现成）；不要只 `FilterXss`。
3. **结构性修复**：尽量不要对拼接后的 `pagedBuilder` 再走 `ParseAsync`；必须保留二次解析时，先对插值内容做 HTML 属性编码/STL 转义（`{`→`&#123;`、`<`→`&lt;` 等），或让拼接值只以纯文本（`HtmlEncode`）出现。
4. **模板引擎最小权限**：匿名渲染禁用或限制 `stl:sqlContent`/`stl:sqlContents`/`stl:pageSqlContents`/`stl:include`/`stl:file` 等危险元素；`Stl:AllowSqlInDynamic=false`；`DatabaseManager.GetString` 改参数化/白名单，数据库连接账号只读最小权限。
5. **一致性/边界回归**：确认 `IsStlElementExists` 与 `GetStlLabels` 对 entity/element 处理一致；检查模板缺失 `pageContents`/`pageItems`、`page` 越界、`word`/`isDefaultDisplay`、`pageNum` 覆盖等行为（复测用）。
6. **监控上线**：见「检测与防御」；并检查同类接口是否也有"未进黑名单却进解析器"的字段。

## PoC

```csharp
// 现状（缺口示例）
var ajaxDivId = StringUtils.FilterXss(request.AjaxDivId);          // 仅 HTML 清洗
template = _settingsManager.VerifiedDecrypt(request.Template);
if (string.IsNullOrEmpty(template) ||
    StlSignUtils.IsSqlBlocked(HttpContext.RequestServices, template))   // 只检查 template
    return this.Error("参数签名校验失败");
// ... ajaxDivId 拼进 clickString -> onclick -> pagedBuilder -> _parseManager.ParseAsync(pagedBuilder)

// 加固（示例）
var ajaxDivId = StringUtils.FilterXss(request.AjaxDivId);
if (string.IsNullOrEmpty(ajaxDivId) || !Regex.IsMatch(ajaxDivId, @"^e_[0-9a-f]+$"))
    return this.Error("invalid ajaxDivId");
template = _settingsManager.VerifiedDecrypt(request.Template);
if (string.IsNullOrEmpty(template) ||
    StlSignUtils.IsSqlBlocked(HttpContext.RequestServices, template, ajaxDivId))  // params string[] 传两段
    return this.Error("参数签名校验失败");
```

原文实测（漏洞态）：`ajaxDivId = e_x{stl:sqlContent queryString="select version()" type="x"}` 时响应出现 `onclick="stlRedirecte_x8.0.45(2)"`；模板签名的验签失败（改签名末位）返回 400“参数签名校验失败”。本加固方案未在原文实测（推断性加固），本机未复跑。

## 变体与关联

- [[web-generic-sqli-siteserver-stl-search-ajaxdivid-second-parse-sql-injection]]：攻击卡（本卡对应的漏洞、链与边界）。
- [[web-generic-sqli-mysql-nowhere-aggregate-sum-groupconcat-waf-bypass]]：取数卡（WAF 拦 where/union 时用 `sum(c=CHAR(...))`、`group_concat(if())`、`extractvalue`）。
- [[web-generic-sqli-readonly-gateway-ast-whitelist-deparse-reparse-bypass]]：同类「检查对象 ≠ 执行对象」的另一种形态——SQL 网关校验输入 AST，却执行 deparse 出的文本（因此要输出重解析 guard）；本卡是模板管线版本（校验 template，却解析拼入未校验串的 pagedBuilder）。
- [[web-dotnet-siteserver-webconfig-connectionstring-des-decrypt-sa]]：同产品的 DES 加密与连接串解密（与本文 template 的 DES+HMAC 机制同源）。
- 变体：任何「签名/黑名单覆盖参数 A，但 A 与参数 B 拼成同一字符串后再解析」的管线（STL/SSTI/模板重渲染）；修复原则相同——把 B 拉进校验集并做白名单，或让 B 不被当模板解析。

## 检测与防御

- **检测信号**：`/api/stl/actions/search` 的 `ajaxDivId` 含 `{stl:`、`stl:sqlcontent`（大小写不敏感）、`stl:include`、`<`、`{`/`}`；200 响应出现 `stlRedirecte_` 后接非常规内容（如 `stlRedirecte_x8.0.45(` 而不是 `stlRedirecte_x(` 后紧跟分页数字）；响应出现 `<!-- stl:sqlcontent error: ... -->`（内层 catch 把 SQL 异常原文回显成注释并写 `ErrorLog` 表）；`ErrorLog` 表出现 `stl:sqlcontent` 异常记录；同一来源对检索接口高频替换 ajaxDivId 并混用 `select`/`@@`/`extractvalue` 等 SQL 片段。
- **防御要点**：见「利用步骤」四层（不二次解析/转义 → 校验集覆盖执行集 + 白名单 → 元素最小权限与只读账号 + 参数化 → 配置开关关闭）；WAF 可拦 `{stl:` 与 `stl:sqlContent` 但须同时覆盖大小写与 `{stl:...}` 实体/`<stl:...>` 元素两种形态，不能只当唯一防线。
- **事件响应**：查 `ErrorLog` 与 Web 访问日志中 `ajaxDivId` 含 `stl:` 的请求；统计被执行的 SQL 内容（`@@datadir`/`information_schema`/`extractvalue`）；确认模板/分页渲染接口是否有同款未进校验的参数。
