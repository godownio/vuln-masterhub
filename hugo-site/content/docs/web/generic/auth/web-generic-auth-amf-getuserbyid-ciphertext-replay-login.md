---
id: web-generic-auth-amf-getuserbyid-ciphertext-replay-login
title: AMF 业务接口泄露密文密码可重放登录：getUserById 返回全字段 password，login 直接接受该密文接管管理员
type: scenario
domain: web
path: web/generic/auth
technique: amf-userinfo-ciphertext-replay-login
tags:
- java
- amf
- flex
- auth
- password-replay
- idor
- information-disclosure
- enumeration
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V978
  verified_at: '2026-11-20T22:15:53+08:00'
  notes: 已对照09-13/20-21截图核对：getUserListByName参数a、getUserById id=38943返回password密文与professionalPost、login用admin+密文重放成功欢迎管理员、getUnitReceiveInfo在JSESSIONID为空时返回password2/5Q==与loginName均与截图一致；密文比较实现为原文推断且卡内已注明边界；原文未给产品名版本未设版本
url: /docs/web/generic/auth/web-generic-auth-amf-getuserbyid-ciphertext-replay-login/
draft: false
kb_aliases:
- AMF 密文密码登录
- getUserById 信息泄露
- password 密文重放
- AMF 未授权访问
- 用户枚举 getUserListByName
---

## 一句话结论

Flex/AMF 系统的业务服务未做鉴权与字段裁剪：`getUserListByName` 按用户名前缀枚举用户，`getUserById` 按数字 id 返回用户全部字段（含服务端加密后的 `password` 密文），`getUnitReceiveInfo` 在 `JSESSIONID` 为空时仍返回接收人信息；而 `login` 接口把客户端提交的密码与库内存储值直接比较，攻击者只要把泄露的 admin 密码密文原样填入登录参数，即可不破解明文直接以管理员身份登录（原文实测成功进入后台）。

## 原理

- **AMF 服务直接暴露业务方法**：Flex/BlazeDS 的 RemotingMessage 用 `destination`+`operation`+`parameters` 指定调用，服务端按方法名反射执行。原文的服务 `userDAO`、`uniteReceiveInfoService` 等方法没有做会话/角色校验，客户端可任意指定 operation。
- **按 id 取全字段导致密码泄露**：`getUserById` 的实现相当于 `select * from user where id=?`，返回对象把 `password`（服务端加密后的密文）、`professionalPost`、`officePhone` 等一并序列化给前端；AMF 没有字段裁剪，攻击者拿到的就是完整实体。
- **密文即口令**：登录接口接收 AMF 参数中的密码字符串后，与数据库中保存的加密值直接比较（没有在服务端重新加密/加盐哈希后比对，也没有要求先解密），因此库内密文与明文在该接口中等价。泄露的 `password` 密文可以原样作为登录密码提交，属于“密文重放/pass-the-ciphertext”。
- **用户名枚举与越权配合**：`getUserListByName("a")` 返回所有 a 开头的用户对象，`getUserById(<id>)` 再按 id 取详细字段；两个方法组合即可枚举出管理员账号与其密码密文。
- **未授权访问放大影响**：`getUnitReceiveInfo` 在去掉/清空 `JSESSIONID` 后仍返回 `loginName`、`password` 密文、`professionalPost` 等字段，说明 AMF 层没有统一的认证入口，攻击者无需任何账号即可收集凭据。
- **边界**：原文只展示密文可重放登录，未说明加密算法与密钥；如果目标把密文与客户端提交值再做一次相同加密后比较，该手法同样成立；若服务端先解密再比对明文，则重放会失败。

## 触发条件

- 目标为 Flex/AMF 应用，`/Audit/messagebroker/amf` 一类端点和 `userDAO` 等服务可达；
- `getUserListByName`、`getUserById` 等方法不需要有效会话，或低权限账号即可调用；
- 用户对象序列化时包含 `password` 等敏感字段；
- `login` 对提交密码与库内存储值做直接比较（密文可重放）。

## 利用步骤

1. 用 AMF 解码流程（见关联卡）确认 `userDAO` 的 `getUserListByName`、`getUserById` 与 `login` 三个 operation 的参数结构。
2. 调用 `getUserListByName`，以 `userName` 前缀（如 `a`、`admin`）枚举用户；从响应 XML 中记录用户 id 与 loginName。
3. 调用 `getUserById`，参数为 `int` 型 id，读取返回对象中的 `password` 字段（密文）及 loginName。
4. 构造 `login` 请求：第一个参数填管理员 loginName（如 `admin`），第二个参数填上一步拿到的 password 密文，按原文的布尔参数原样保留。
5. 发送请求，响应中出现管理员登录态/欢迎信息即成功；随后访问后台功能。
6. 另外可清空 `JSESSIONID` 调用 `getUnitReceiveInfo` 等接口，验证是否存在无会话数据泄露，扩大凭据收集面。

## PoC

按 id 读取用户全部字段（原文 id=38943）：

```xml
<destination>userDAO</destination>
<operation>getUserById</operation>
<parameters>
  <int>38943</int>
</parameters>
```

响应对象中的关键字段（原文截图）：

```xml
<entry><string>password</string><string>6...</string></entry>
<entry><string>professionalPost</string><string>高级</string></entry>
<entry><string>loginName</string><string>...</string></entry>
```

用泄露密文登录（原文把 login 的第二个参数替换为密文）：

```xml
<operation>login</operation>
<parameters>
  <string>admin</string>
  <string>&lt;从 getUserById 获取的 password 密文&gt;</string>
  <boolean>true</boolean>
</parameters>
```

未授权读取接收人信息（原文 `JSESSIONID` 置空仍返回数据）：

```http
POST /Audit/messagebroker/amf HTTP/1.1
Content-type: application/x-amf
Cookie: JSESSIONID=

<operation=getUnitReceiveInfo 的 AMF 请求体>
```

## 变体与关联

- **同类“密文即凭据”**：[[web-generic-auth-mkcms-cookie-credential-db-compare]]（Cookie 直接携带口令哈希与库内值比对）原理相同但载体不同；本卡是 AMF 业务接口泄露密文后经 login 重放。
- **同类“用户接口泄露哈希/密文”**：[[web-generic-auth-nuims-getuser-userid-idor-password-hash]]（显式 UserId 越权读 bcrypt 哈希）；AMF 场景下 getuserbyid 是同一类 IDOR+字段泄露。
- **AMF 测试入口**：[[web-generic-amf-binary-request-decode-testing]] 提供从二进制流量到可测 XML 的完整流程。
- **边界**：原文未给出服务端代码与加密算法，密文重放是否成立取决于 login 的比较实现；本卡按原文实测结果记录，复现时先确认比较方式。

## 检测与防御

- **检测**：审计 AMF 端点对 `getUserById`、`getUserListByName`、`getUnitReceiveInfo` 的调用频率与来源；同一会话/无会话批量遍历 id、用户名前缀的行为告警；登录请求中密码字段长度异常（等于密文长度）或值直接来自用户信息接口的关联告警。
- **修复**：所有 AMF 方法接入统一认证与按方法授权；响应对象使用 DTO 白名单字段，禁止返回 password/手机号等敏感字段；登录改为服务端加盐哈希比对（bcrypt/PBKDF2/Argon2），不把库内密文当作可提交凭据。
- **加固**：`getUserById`、`getUnitReceiveInfo` 校验调用者与目标用户关系；对枚举/爆破做频率限制；AMF 端点最小化暴露，关闭不用的 remoting destination。
