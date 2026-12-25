---
id: web-generic-auth-forgot-password-ciphertext-echo-plaintext-decrypt-oracle
title: 找回密码多步流程的密文回显解密 oracle：把上一响应密文字段塞进验证身份接口的回显参数位，响应 JS 返回明文，配合用户名爆破批量解密用户信息
type: scenario
domain: web
path: web/generic/auth
technique: forgot-password-ciphertext-field-echo-plaintext-decrypt-oracle
tags:
- web
- auth
- oracle
- encryption
- forgot-password
- user-enumeration
- pii
- info-disclosure
- business-logic
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1388
  verified_at: '2026-12-19T16:51:09+08:00'
  notes: 已对照原文 content.md 与图 03-07 核对：找回密码第一步按证件号/用户名返回用户字段（部分明文部分密文 cipCstNo/cipCtfno/cipMobile/cipNameCN）、第二步验证身份接口提交全部密文后响应 JS 的 getMsg() 回显某字段明文(var cipCtfno=...)，换位提交可当解密 oracle，并用 Intruder top500 用户名爆破放大，均与原文/截图一致；卡内明文以占位符表示；dedup top related 为 CTF Cookie uid 解密 oracle 等，入口载体不同非同链。无版本信息未设。
url: /docs/web/generic/auth/web-generic-auth-forgot-password-ciphertext-echo-plaintext-decrypt-oracle/
draft: false
kb_aliases:
- 验证身份接口 明文回显
- 密文字段换位 解密
- 找回密码 密文 明文 oracle
- 忘记密码 密文解密
- 响应 JS 回显明文
- 参数换位解密 oracle
---

## 一句话结论

某应用「忘记密码」多步流程中，第一步提交登录名（证件号/用户名）会返回用户信息，但姓名、手机号、证件号等字段是密文（如 `cipCstNo`、`cipCtfno`、`cipMobile`、`cipNameCN`）；下一步「验证身份」接口要求把这些密文原样提交，而其响应 JS 会把某个参数的明文回显（`var cipCtfno = '杨...'`）。把任意待解密的密文字段放到这个会被明文回显的参数位上提交，服务端解密后就把其明文写进响应 JS——一个业务层解密 oracle；先用常见用户名爆破第一步收集大批密文，再用它批量还原证件号、手机号、姓名。

## 原理

- **响应字段区分明文/密文**：该应用请求参数不加密，但响应对“前端需要用到的字段”返回明文、其余字段以密文（混淆加密）返回；第一步找回密码（`...E.txt.do` / 类似接口）对证件号/用户名都返回同一套字段：`cipCstNo`、`cipNameCN`、`cipCtfno`、`cipMobile`、`cipAlias`、`INDIV_MOBILE`、`CUST_NAME` 等。
- **验证接口回显明文**：第二步「验证身份」（`...Identity.do`）请求中提交上述全部密文；其响应是带脚本的页面，`getMsg()` 等 JS 里有 `var cipCtfno = '...'` 这类**明文**赋值——本来只给前端显示用的值，成了对提交密文的解密回显。
- **密文换位当 oracle**：同一系统的这些密文字段用同一套密钥/算法，接口对字段语义与密文内容并不绑定；把姓名密文（或任何想解的密文）填到那个会回显明文的字段位置上提交，响应 JS 就把它解成明文返回——“试试别的参数放到这个位置，Bingo”。
- **配合枚举放大**：第一步忘记密码对用户名/证件号无锁定、返回密文字段；用户名空间小（top500/top100 常见登录名，证件号可枚举），用 Intruder 爆破第一步即可大量收集“用户名→密文组”，再借 oracle 批量解密得到姓名、手机号、证件号。
- **相似面**：任何“接收加密消息并在响应中回显其中某个明文”的接口都有此风险；原文提示这种思路对其他返回请求密文的接口同样可能适用。

## 触发条件

- 找回密码/身份验证是多步流程：第一步用登录名（用户名/证件号）查询并返回多枚密文字段；第二步提交这些密文。
- 第二步的响应（HTML/JS/JSON）对其中某个参数返回解密后的明文，且参数位置可替换为任意密文。
- 各密文字段使用同一密钥/算法（同一系统内通常如此）。
- 第一步可通过常见用户名/证件号枚举（无锁定或锁定宽松）。

## 利用步骤

1. 点「忘记密码」，分别用证件号和用户名尝试第一步（截图显示返回“姓名/电话/证件号”等字段，其中 `INDIV_MOBILE`、`CUST_NAME` 的 `value` 为明文或密文，视参数而定）。
2. 进入第二步「验证身份」，抓包看请求：`cipCstNo=...&cipMobile=...&cipCtfno=...&cipNameCN=...&checkCode=&cipAlias=...`（均密文）。
3. 看响应 JS：出现 `var cipCtfno = '杨...'` 这类明文赋值——确认该位置（参数）会被服务端解密并回显。
4. 把其他密文字段（如姓名、手机号的密文）替换进该参数位重放，响应 JS 返回对应明文；逐字段重复即解出全部。
5. 用 Burp Intruder 对第一步做用户名爆破（top500 列表，如 yangfan、zhangming…），保存每个 200 响应的密文组。
6. 对收集到的密文逐个用步骤 3-4 的 oracle 解密，得到大量用户的姓名、手机号、证件号、用户名。

## PoC

第二步请求（节选，值均为密文）：

```http
POST /<path>/Identity.do HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

cipCstNo=<cipher>&cipMobile=<cipher>&cipCtfno=<cipher>&cipNameCN=<cipher>&checkCode=&cipAlias=<cipher>&NEW_OLD_FLAG=
```

响应 JS（节选）：

```javascript
function getMsg() {
    //获取手机号
    var cipMobile = 'ACC66...E02D3BE';
    var cipNameCN = 'C0S7665...';
    var cipCtfno = '<明文姓名>';
    ...
}
```

替换参数位后：把 `cipCtfno=<待解密字段密文>` 放进请求，响应中 `var cipCtfno = '<该密文的明文>'`。

## 变体与关联

- 同类“解密回显 oracle”的 CTF 形式：[[ctf-web-encrypted-uid-cookie-decrypt-echo-oracle]]（把任意密文替换进反解字段即可解明文）。
- 服务端“重加密 oracle”（明文进→密文出）：[[web-generic-auth-encrypted-id-edit-page-reencrypt-oracle-idor]]。
- 找回密码枚举：[[web-generic-auth-forgot-password-enum-lockout-aware-weakpass-brute]]（短信/弱口令滚库方向）。
- 边界：第二步参数换了位置但服务端校验密文与字段名一致性时会失败；响应不回显或回显掩码（如 `15****1234`）时只能拿到部分信息；需要有能爆破登录名的第一步。

## 检测与防御

- 服务端不要在处理密文参数时把解密结果写入响应（含 JS 变量）；前端展示用掩码值或服务端渲染，不下发完整明文。
- 参数与密文绑定：对密文字段做 AEAD/签名并绑定字段名（同一密文不能被挪作他用）。
- 找回密码第一步加验证码/限速/锁定与防枚举（统一响应文案）；不再对非法参数顺序做“回显解密”。
- 检测：同一 IP 大量不同登录名请求找回密码第一步；第二步请求中密文字段被重复/错位提交（如 `cipMobile` 的值出现在 `cipCtfno` 里）；响应 JS 中出现完整明文姓名/手机号。
