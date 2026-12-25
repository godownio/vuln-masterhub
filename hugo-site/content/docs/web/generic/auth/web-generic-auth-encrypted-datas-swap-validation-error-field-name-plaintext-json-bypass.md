---
id: web-generic-auth-encrypted-datas-swap-validation-error-field-name-plaintext-json-bypass
title: '加密 datas 接口报错泄露必填字段：换入其他接口密文触发 validation.required（_exceptionFieldName: Type/No），构造完整明文 JSON 直接绕过前端加密'
type: scenario
domain: web
path: web/generic/auth
technique: encrypted-datas-error-field-name-leak-plaintext-json-bypass
tags:
- web
- auth
- encryption
- error-message
- information-disclosure
- validation
- plaintext-bypass
- burp
- business-logic
- json
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1388
  verified_at: '2026-12-19T16:51:13+08:00'
  notes: 已对照原文 content.md 与图 08-11 核对：ProQry.do 的 datas 密文换入其他接口密文后返回 jsonError validation.required 泄露 _exceptionFieldName Type/No(类型不能为空/不能为空)，按泄露字段构造明文 JSON {_locale,Type,No} 直接被后端解析并返回业务数据(RouterJnlNo/BankId/List/CardNbr 等)，与原文与截图一致；原文样例写作 data 而截图与后续为 datas，卡内已兼容表述；无受影响版本未设；dedup 候选均为其他前端加密逆向/响应篡改卡，非同链。
url: /docs/web/generic/auth/web-generic-auth-encrypted-datas-swap-validation-error-field-name-plaintext-json-bypass/
draft: false
kb_aliases:
- 加密请求 制造报错 拿字段名
- 明文 JSON 绕过加密
- _exceptionFieldName 泄露
- validation.required Type No
- datas 换密文报错
- 给加密请求制造点错误
- JSON 校验错误回显字段名
---

## 一句话结论

当请求体把业务参数整体加密在 `data`/`datas` 字段（如 `{"_zh":"...","data":"<密文>"}`）时，不必复刻加密：先拿其他功能请求里的 `datas` 密文替换本接口的 `datas` 重放，后端解密后因结构不符返回 JSON 校验错误，错误里的 `_exceptionFieldName`/`_exceptionMessage`（如 `validation.required` + `Type` / `No` / “类型不能为空”“不能为空”）直接泄露必填字段名；再按泄露字段拼出完整明文 JSON 请求，若服务端同时接受明文与密文（原文实测可），就绕过了前端加密直接控制参数。

## 原理

- **错误信息的字段名泄露**：后端收到密文先解密再按接口 schema 校验；换入别的接口的密文能解密成 JSON 但不是本接口所需结构 → 校验器抛 `{"jsonError":[{"_exceptionMessageCode":"validation.required","_exceptionFieldName":"Type","_exceptionMessage":"...类型不能为空"},{"_exceptionFieldName":"No","_exceptionMessage":"...不能为空"}]}`，把必填字段名、类型中文名都告诉攻击者，省去凭空猜参数名。
- **为什么明文能通**：这类系统通常有一个“解码层”处理 `data`/`datas` 字段后交给业务层；当提交的已是明文 JSON（没有密文/解密失败时按明文解析或走另一分支）时，后端仍按同一 schema 处理。原文实测：把构造好的明文 JSON 直接 `POST ...ProQry.do?BankId=9999&_locale=zh_CN`，后端接收并解析，返回完整业务数据（含流水号、卡号末四位等）。
- **价值**：前端加密是很多系统防止改参的主要手段（RSA/AES 加解密在 JS 里，逆向成本高）；“换密文触发报错 → 拿字段名 → 明文请求”给了不逆向加密即可篡改任意参数的路径（如改 No、Type 枚举他人记录）。
- **观察顺序**：正常请求返回正常数据 → 换 `datas` 后返回 `000063`（未找到客户记录）/`validation.required`（Type、No 为空）→ 补 `Type:"1"`、`No:"..."` 后得到业务数据（RouterJnlNo、BankId、List、CardNbr 等）。

## 触发条件

- 接口用 JSON/表单提交，业务参数整体加密在 `data`/`datas` 字段（密文可跨接口拿到）。
- 后端对解密后的对象做 schema 校验，且校验错误明细（`_exceptionFieldName`/`_exceptionMessageCode`/`_exceptionMessage`）回显给客户端。
- 后端对未加密的明文 JSON 请求也解析（兼容/双模式；或解密失败后 fallback 明文）。
- 字段名与类型在错误里可直接读出（validation.required）。

## 利用步骤

1. 抓正常功能请求：`POST /<path>/ProQry.do?BankId=9999&_locale=zh_CN`，body `{"_locale":"zh_CN","datas":"<密文>"}`，响应返回业务数据。
2. 从不相关接口复制任意 `datas` 密文替换进来重放。
3. 读错误响应：`_exceptionMessageCode":"000063","_exceptionFieldName":"未找到 ... 客户记录"`；再试常见字段组合，得到 `validation.required` + `_exceptionFieldName":"Type"`（“类型不能为空”）、`No`（“不能为空”）。
4. 按泄露字段构造完整明文 JSON：`{"_locale":"zh_CN","Type":"1","No":"<目标编号>","...":...}`，直接 POST。
5. 响应返回 `RouterJnlNo`、`BankId`、`HostTrsDate`、`List`（`CardNbr`、`CradHolder`、`AppStatus`、`InputDt` 等）——明文请求被接收并执行。
6. 之后可自由改字段（No/Type 等）遍历/越权；如接口在加密分支另有签名校验，明文分支若跳过则影响更大。

## PoC

正常加密请求：

```http
POST /<path>/ProQry.do?BankId=9999&_locale=zh_CN HTTP/1.1
Host: target
Content-Type: application/json; charset=utf-8

{"_locale":"zh_CN","datas":"MyDGW1Urc6U3BprJiJck2wwrOtoAx/DVhnlBafv8bY="}
```

换入别的接口密文后（校验错误泄露字段名）：

```json
{"jsonError":[{"_exceptionMessageCode":"validation.required","_exceptionFieldName":"Type","_exceptionMessage":"<...>类型不能为空"},
{"_exceptionMessageCode":"validation.required","_exceptionFieldName":"No","_exceptionMessage":"<...>不能为空"}]}
```

构造的明文 JSON：

```http
POST /<path>/ProQry.do?BankId=9999&_locale=zh_CN HTTP/1.1
Host: target
Content-Type: application/json; charset=utf-8

{"_locale":"zh_CN","Type":"1","No":"<target-no>"}
```

响应（节选）：`{"RouterJnlNo":"...","BankId":"9999","List":[{"AppStatus":"99","CardNbr":"...00079612",...}]}`

## 变体与关联

- 同为“绕过前端加密”的其他路子：DevTools 加密前改 Scope 明文变量、前端加密算法复刻、[[web-generic-auth-plaintext-response-tamper-cardno-frontend-reencrypt-idor]]（篡改明文响应借前端重加密）。
- 密文/明文双模式接收的越权也常见于加密参数 IDOR：[[web-generic-auth-encrypted-id-edit-page-reencrypt-oracle-idor]]。
- 变体：换入截断/乱码密文触发解密异常，异常堆栈/类型错误也可能泄露内部类名与字段；若只回显通用错误，可换用“字段类型错误（如给 No 传对象/数组）”继续探测字段。
- 边界：后端只接受密文（明文请求被解密层拒绝）时不成立；错误信息被统一包装成通用提示时拿不到字段名；有 WAF 拦截大量非法 `datas` 时报错路径被阻断。

## 检测与防御

- 错误响应只给通用提示与 traceId，不返回 `_exceptionFieldName` 等内部字段/schema 明细；校验错误文案不下发字段名（或只在服务端日志记录）。
- 严格只接受一种传输格式：要求加密就必须拒绝明文请求；`data`/`datas` 必须用带字段绑定的加密+认证（AEAD/签名），避免跨接口密文重用（不同接口不同密钥/上下文）。
- 检测：请求中 `datas` 明显非 Base64/密文格式（明文 JSON）；把其他接口密文换入引起的 validation.required 密集报错；同接口大量不同 Type/No 的明文请求。
