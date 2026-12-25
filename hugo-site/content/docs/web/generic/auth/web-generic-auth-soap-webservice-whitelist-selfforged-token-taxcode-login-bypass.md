---
id: web-generic-auth-soap-webservice-whitelist-selfforged-token-taxcode-login-bypass
title: CXF SOAP 接口鉴权链逐层绕过：过滤器白名单免 session 进 auth，时间戳 token 可本地自签，loginForm 仅凭公开可查税号无密码放行
type: scenario
domain: web
path: web/generic/auth
technique: java-cxf-soap-filter-whitelist-selfforged-token-taxcode-login-bypass
tags:
- java
- cxf
- soap
- webservice
- auth-bypass
- filter-whitelist
- token-forgery
- hardcoded-key
- passwordless-login
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1478
  verified_at: '2026-12-21T16:11:12+08:00'
  notes: '已对照全文与37张图核对：01 web.xml 认证 Filter 映射 /*，02 doFilter 仅放行 GET/POST、webServiceCheck→chain、sessionValid 否则跳登录，03 webServiceCheck 用 indexOf 三个 WebService 前缀，04 UriCode 枚举，05 CXFServlet 映射同前缀，06 WSDL 服务列表，07 zKey 硬编码的 auth + EncryptRlt，08-10 OuterService.busiInvoke/xmlToBean/checkMethod→StrategyFactory→service.check/execute，11 xmlToBean 用 SAXReader 读 /ROOT/HEAD/* 加 _H 与 /ROOT/BODY/*、toLowerCase+underlineToCamel+BeanUtils.populate，14-16 ROOT/HEAD/BODY 结构与 cpcodeH/nsrdjNoH/methodH 等字段，17-19 check 链顺序与实现选择，20 checkTranToken（构造参数 WEBSERVICE_TOKEN_EXPIRIES），21 encrypt=strEnc(data+separator+now)、decrypt 拆 [数据,时间戳] 校验 minutesBetween<minutes+12，22-23 loginForm 命名查询按 QYDM/NSRDJ_NO/SHXY_NO 且 setCpcodeH，24-27 StrategyFactory 与 execute 按方法名分派，28-30 XPath /ROOT/BODY/TABLE[CPCODE][XH]/ZYFP_NO 拼 customViewSQLStr 并打印 SQL，31/36 Burp POST 带 X-Forwarded-For: 127.0.0.1 与 300 交易失败，33-35 用 des.encrypt(cpcode) 自签并与 model.getCpcodeH().equals(token) 比对，37 校验链走通后业务层异常 300 操作失败…接口方法调用异常，均与卡一致。已修正 token 句（原文以 cpcodeH.equals(解密结果)
    比对，非仅非空），token PoC 标注为泛化示意。系统/厂商域名、作者与站点名未入卡；id 的 taxcode 为通用词。dedup：xfire 白名单卡等为不同应用/校验链，非同链；dup-scan 无 pair。未在真实环境复现（原文未构造 SQL 注入）。'
url: /docs/web/generic/auth/web-generic-auth-soap-webservice-whitelist-selfforged-token-taxcode-login-bypass/
draft: false
kb_aliases:
- SOAP 接口鉴权链绕过
- CXF WebService 未授权调用
- WebService 白名单免登录
- token 自签绕过
- 时间戳 token 伪造
- 税号登录绕过
- loginForm 无密码放行
- WebService 响应硬编码密钥解密
---

## 一句话结论

Java CXF SOAP 服务把 WebService 路径前缀整体列入认证过滤器的免登录白名单，真正的门禁是服务方法内的一串“校验链”（cpcode/method → 时间戳 token → 配置 → loginForm → 白名单/合法性）；由于 token 由写死在代码里的工具类按“数据+时间戳”生成（无独立密钥，可复刻自签），loginForm 只按企业代码/纳税人识别号/统一社会信用代码查表且不校验密码（这些号码可从公开企业信息渠道查到），攻击者可直连 SOAP 的 auth 方法、本地生成 token、填入公开税号逐层过关，未登录即进入业务方法分发与执行。

## 原理

- **免会话入口**：web.xml 中认证 Filter 映射 `/*`，`doFilter` 只放行 GET/POST，随后 `webServiceCheck(request)` 判断 requestURI 是否包含 WebService 路径前缀（多个 `/<xx>Wss/` 形态），命中则直接 `chain.doFilter` 跳过 session 校验；CXFServlet 同样映射在这些前缀上。SOAP 端点因此不依赖会话，鉴权被下移到方法内部。
- **XML→Bean 映射规则**：SOAP 方法 `auth(String xmlSource)` 把整段 XML 交给外层服务，`xmlToBean` 用 SAXReader 解析成 Document 后 `readXmlToMap(doc, "/ROOT/HEAD/*")` 与 `readXmlToMap(doc, "/ROOT/BODY/*")`：
  - HEAD 区每个键追加 `H` 后缀；
  - 所有键 `toLowerCase()` 后做下划线转驼峰（`underlineToCamel`），如 `nsrdj_No` → `nsrdjNoH`、`cpcode_P` → `cpcodePH`；
  - `BeanUtils.populate(model, map)` 按属性名写入模型。BODY 键同样转驼峰但不加 H（如 `ZYFP_NO` → `zyfpNo`）。构造 payload 必须先按这段命名换算规则拼 XML 标签。
- **校验链**：`check(model)` 依次执行 checkCpcode、checkMethod、checkTranToken、checkConf、loginForm、checkCpcodeWhitelist、checkLegalCpcode，任一步返回非空错误对象即短路返回。
- **token 可自签**：`checkTranToken` 取 HEAD 的 `cpcode_P`（模型属性 cpcodePH），用 token 加/解密类 `decrypt()` 解密出数据与时间戳（原文后续调试代码再以 `model.getCpcodeH().equals(token)` 比对一致才通过，即加密的 data 就是该 cpcode）；该类 `encrypt(data)` = `strEnc(data + separator + 当前时间)`，`decrypt()` 拆出 [数据, 时间戳] 并只校验 `minutesBetween(时间戳, 现在) < 有效期 + 12`，过期返回 null。加密所需常量都在代码里（构造参数只是有效期分钟数），拿到代码或同类组件后调用同一加密类 `encrypt(企业标识)` 就能在本机生成带当前时间戳的合法 token——token 实质只是“带过期校验的时间戳密文”，不绑定会话与用户。
- **loginForm 无密码**：`loginForm` 执行命名查询，约 `SELECT CODE AS cpcode FROM CPCODE ... WHERE QYDM = :cpcodeH OR NSRDJ_NO = :cpcodeH OR SHXY_NO = :cpcodeH`，命中任意一行即 `model.setCpcodeH(查到的 cpcode)` 放行。输入的是企业代码/纳税人登记号/统一社会信用代码这类公开标识，不校验口令，且可在公开企业信息查询渠道查到。
- **业务分发与 SQL 拼接面**：校验链通过后 `StrategyFactory.creator(model.getMethodpre(), ...)` 按 METHOD 字段取业务实现，`service.execute(model)` 执行；业务方法再从同一 XML 用 XPath `/ROOT/BODY/TABLE[CPCODE='..'][XH='..']/ZYFP_NO` 取值，拼出 `select '..' as cpcode, .. from dual union all ..` 形态的 `customViewSQLStr` 交给命名查询执行，存在字符串拼接的 SQL 注入面。
- **响应加密**：结果以硬编码常量 `zKey` 经 `EncryptRlt → EncodeString(resource, key)` 加密返回；解密工具 `DecodeRlt → DecodeString(resource, key)` 也在代码里。zKey 写死在代码中，响应可离线还原。
- **错误信息 oracle**：校验链失败统一返回“交易失败，调用申请不通过或已失效”之类 300 错误；全部通过进入业务层后抛异常返回“操作失败，…接口方法调用异常”。错误文本变化即说明校验链已走通。

## 触发条件

- Java 应用的认证 Filter 按路径前缀把 WebService/SOAP 路径整体免 session（CXF 等 Servlet 型 WebService 挂在同前缀）。
- 方法内校验链是“自包含”弱校验：token 无独立服务端秘密（算法/常量在可获得的代码中）、loginForm 仅凭公开可查的企业标识且无口令、其余内置校验（白名单、合法性）可用真实企业信息满足。
- 攻击者可拿到代码或组件（源码审计、泄露 jar、反编译）来复刻加密类与 XML 字段映射。
- 原文请求截图中附带 `X-Forwarded-For: 127.0.0.1`（推测用于满足按来源 IP 的内置校验，原文未展开）。

## 利用步骤

1. 读 web.xml：找认证 Filter 的免登判定（webServiceCheck/白名单前缀）与 CXFServlet 的 url-pattern，确定免 session 的 SOAP 前缀。
2. 枚举 SOAP 端点与 WSDL（`?wsdl`），定位接收 `xmlSource` 字符串的 auth 方法。
3. 静态跟进 `auth → 外层服务 → xmlToBean → check 链`，记录：XML 结构及 HEAD/BODY 命名换算、check 链每一步、token 加解密实现与有效期常量、loginForm 的命名查询 SQL。
4. 写测试或在本地复用同类组件：调用 token 加密类 `encrypt(企业标识)` 生成 cpcode_P（token 带时间戳有效期，需现算现用）。
5. 从公开企业信息查询渠道取一个真实企业代码/纳税人识别号填入 HEAD 的 CPCODE；按换算规则拼 HEAD（METHOD 等字段）与 BODY/TABLE 节点。
6. 直接 POST SOAP `auth`（Content-Type: text/xml，SOAPAction，无需登录会话）。失败时按错误文本定位：token 过期/不通过则重签；cpcode 查无则换公开税号。
7. 错误信息从“交易失败，调用申请不通过或已失效”变成“操作失败，…接口方法调用异常”，即说明校验链通过、已进入业务方法分发与执行。
8. 用代码中的 `DecodeRlt`（硬编码 zKey）解密响应密文；对照业务方法的 XPath 与 `customViewSQLStr` 拼接点构造 BODY 数据，进一步尝试 SQL 注入（原文未给出完整注入构造）。

## PoC

原文未给出完整可复制的 HTTP PoC，只给出关键片段：

```http
POST /<应用>/<免登 WebService 前缀>/<服务> HTTP/1.1
Content-Type: text/xml;charset=UTF-8
SOAPAction: <namespace>
X-Forwarded-For: 127.0.0.1

<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <auth>
      <xmlSource><![CDATA[
<ROOT>
  <HEAD>
    <METHOD>业务方法常量</METHOD>
    <CPCODE>统一社会信用代码/纳税人识别号</CPCODE>
    <cpcode_P>encrypt(CPCODE) 生成的 token</cpcode_P>
    <nsrdj_No>...</nsrdj_No>
    <sb_Ym>1</sb_Ym><sb_Pc>1</sb_Pc><qylx>1</qylx>
  </HEAD>
  <BODY>
    <TABLE>
      <CPCODE>...</CPCODE>
      <XH>...</XH>
      <ZYFP_NO>...</ZYFP_NO>
    </TABLE>
  </BODY>
</ROOT>
      ]]></xmlSource>
    </auth>
  </soapenv:Body>
</soapenv:Envelope>
```

自签 token（据原文调试代码整理的示意，类名已泛化；构造参数为 token 有效期分钟数）：

```java
TokenCrypto des = new TokenCrypto(WEBSERVICE_TOKEN_EXPIRIES);
String token = des.encrypt("<企业统一社会信用代码>"); // 与 HEAD 中 cpcode_P 同格式
```

解密响应：

```java
String plain = EncryptDynamicUtils.DecodeString(resource, "<代码中的 zKey 常量>");
```

校验链通过后业务层拼出的 SQL 片段（原文本地调试输出）：

```sql
select '11' as cpcode, '1111' as fp_dm, '111' as xh, '111' as inv_no, '1111' as zyfp_no from dual
union all select '11' as cpcode, '12111' as fp_dm, '111' as inv_no, '12111' as zyfp_no from dual
```

## 变体与关联

- 关联：[[web-java-framework-xfire-services-filter-whitelist-unauth-invoke]]（同类形态：过滤白名单放行 SOAP 端点后方法内只有硬编码常量校验，直接未授权调用）。
- 关联：[[web-generic-auth-login-phone-any-password]]（只校验标识存在、不校验密码的登录逻辑）。
- 关联：[[web-generic-auth-yii-oa-withub-hardcoded-md5-token-arbitrary-login]]（硬编码密钥 + 固定算法 token 可自签）。
- 关联：[[web-generic-xxe-java-parser-api-audit-seven-sinks]]（同一 xmlSource 入口用 SAXReader 未禁外部实体，原文只点到未展开）。
- 变体：token 的“数据+时间戳”式可换成 MD5/HMAC 等，只要密钥/算法在可得代码中；loginForm 仅凭税号可换成仅凭手机号/工号/邮箱等公开或可枚举标识的登录校验。
- 边界：token 由服务端随机密钥签发或绑定会话/一次性 nonce；loginForm 有口令或验证码；过滤器用精确路径白名单或网关统一鉴权——任一成立即失效。

## 检测与防御

- 修复：认证过滤器不要整体免登 WebService 前缀；SOAP 端点应做会话或网关级鉴权。
- 修复：token 由服务端秘密签发并绑定身份与会话，密钥不进入可分发代码；企业标识登录必须配口令/证书/验证码；loginForm 不得只凭公开税号放行。
- 修复：接口响应加密使用协商或随机密钥；仅更换硬编码 zKey 不足以防护。
- 修复：xmlToBean 的 SAXReader 禁外部实体；XPath 与 SQL 使用参数化，不要拼接 XML 取值。
- 检测：未带会话 Cookie 的 SOAP POST、`?wsdl` 探测后紧接着的 auth 调用；来源 IP 头被改写（X-Forwarded-For: 127.0.0.1）；300 错误文本从“交易失败…”变成“…接口方法调用异常”；同一端点短时间多次换 CPCODE 重放。
