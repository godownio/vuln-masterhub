---
id: web-generic-auth-plaintext-response-tamper-cardno-frontend-reencrypt-idor
title: 明文响应改卡号触发前端 RSA 重加密越权：篡改「我的账户」返回包 cardNO，前端把篡改值加密进「账户详情」请求，水平越权查他人账户
type: scenario
domain: web
path: web/generic/auth
technique: response-plaintext-cardno-tamper-frontend-reencrypt-idor
tags:
- web
- auth
- idor
- response-tampering
- encrypted-request
- rsa
- client-side
- horizontal-privilege-escalation
- business-logic
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1388
  verified_at: '2026-12-19T16:51:05+08:00'
  notes: 已对照原文 content.md 与图 01/02 核对：我的账户 POST /users/cardcenter.do 请求体 RSA 加密而响应明文、篡改响应 cardNO(12345678→62308452) 后点账户详情由前端加密发出并返回他人 Name/cardNO 等字段，与原文一致；卡内姓名以占位符表示；无受影响版本信息未设。与既有 App 响应污染代签卡 web-generic-auth-response-poisoning-native-resign 同属响应篡改借客户端原生加密思路，但本卡为 Web/RSA 实测案例且打出 IDOR 结果，dedup 判 new，非同链。
url: /docs/web/generic/auth/web-generic-auth-plaintext-response-tamper-cardno-frontend-reencrypt-idor/
draft: false
kb_aliases:
- 修改返回包越权
- 返回包改 cardNO 越权
- 明文响应 加密请求 越权
- 前端代加密 越权
- RSA 接口 修改响应包
- 篡改响应包做水平越权
---

## 一句话结论

当系统所有 POST 请求的参数都用前端 RSA 加密、但响应是明文时，可以不改密文：在「我的账户」的明文响应里把 `cardNO` 从自己的卡号改成他人卡号，前端页面按篡改后的 value 显示，点击「账户详情」时前端用自己的加密逻辑把被篡改的卡号 RSA 加密后发出——服务端解密并只校验登录不校验归属，直接返回他人账户的姓名、卡号、开户行、余额、手机号等，形成水平越权。

## 原理

- **加密只保护请求、不保护响应**：前端把每个 POST 请求体整体 RSA 加密（如 `RSA=<密文>`），直接改请求参数不可行；但响应是明文返回（前端展示需要从上一个请求的 JSON 里取数据），响应可被中间人任意修改。
- **前端把响应值当作下一请求的输入**：页面“账户详情”的请求参数取自前一个“我的账户”响应里的卡号（原文：下一步请求直接使用前端标签中的 value 卡号进行查询）。篡改响应即可让前端取到攻击者想要的值。
- **借前端完成合法加密（代加密）**：改完响应后走正常 UI 流程，前端 JS 用服务端公钥把篡改值加密成合法请求；服务端解密后拿到的是攻击者指定的卡号，且请求本身“合法”（加密/签名均正确）——绕过加密不必还原算法。原文形容：修改上一请求的返回包内容，即为下一请求的水平越权做铺垫。
- **越权成立点**：账户详情接口只校验是否登录，不校验 cardNO 是否属于当前会话用户 → 水平越权；原文还提到某处功能可借此用他人银行卡缴费（同类越权）。

## 触发条件

- 系统的请求参数经前端加密（本例整体 RSA），直接改参数/重放无效；但响应体为明文 JSON/HTML。
- 某业务参数（如卡号、账号 id）的值来自上一接口响应并回填进下一请求（前端页面 value / 隐藏标签）。
- 后续接口只做登录态校验，不校验记录归属（IDOR）。
- 测试者可做中间人（Burp 等）修改响应并驱动客户端再发请求。

## 利用步骤

1. 登录后进入「我的账户」，抓 `POST /users/cardcenter.do` 请求（`RSA=<密文>`）与明文响应：
   `{"body":{"Name":"<user>","cardNO":"12345678","value":"24.33","Address":"...","tel":"..."}}`。
2. 在代理中把响应里的 `cardNO` 从自己的 `12345678` 改成目标账号（如 `62308452`），放行给前端；页面显示篡改后的账号。
3. 点击该账户的「账户详情」子功能：前端发出加密的 `POST /users/cardcenter.do`（参数由篡改后的卡号构造），无需解密/重加密。
4. 看响应（明文 JSON）：返回他人 Name、cardNO、Type、calType、bankAddr、cardValue、Address、tel 等 → 水平越权查询成功。
5. 换不同目标卡号重复步骤 2-4 即可遍历；若系统其他功能使用同一卡号源（如缴费），同样可借他人卡号发起操作。

## PoC

正常请求（请求体整体 RSA 加密）：

```http
POST /users/cardcenter.do HTTP/1.1
Host: target

RSA=ERfiegiue478y784goehghoHIGUIUUg*^&^(*^%fdfgsg)
```

正常明文响应（把 cardNO 改成目标账号）：

```json
{"body":{"Name":"<user>","cardNO":"62308452","value":"24.33","Address":"...","tel":"..."}}
```

下一页「账户详情」（前端把篡改后的卡号加密后发出）响应：

```json
{"body":{"Name":"<another user>","cardNO":"222222","Type":"CNY","calType":"001","bankAddr":"...","cardValue":"24.33","Address":"...","tel":"..."}}
```

## 变体与关联

- 同一手法（响应篡改让客户端原生签名/加密）的系统性卡片：[[web-generic-auth-response-poisoning-native-resign]]（无案例、confidence=low）；本卡为加密请求体系（RSA）下的实测案例，含具体篡改字段（cardNO）与越权结果，作为其 append_scenario 保留。
- 服务端侧加密 oracle 变体（改明文 id 让服务器返回对应密文）：[[web-generic-auth-encrypted-id-edit-page-reencrypt-oracle-idor]]。
- 相关：DevTools 在加密前改请求对象可达到同样“借前端加密”效果；加密请求体系的其他越权（加密参数 id 遍历）见 [[web-generic-auth-encrypted-id-edit-page-reencrypt-oracle-idor]]。
- 边界：若前端对响应值做校验（格式/本地状态一致性）或响应也加密/签名，则篡改响应不可行，需回到解密算法复刻。

## 检测与防御

- 服务端以会话为权威：账户详情等接口按会话用户校验 cardNO 归属，不信任客户端传入的标识（签名/加密有效也不等于有权）。
- 对响应做完整性保护或至少敏感字段加密，减少中间人改响应（不能替代服务端鉴权）。
- 检测：同一会话的返回包被修改（代理特征）；短时间以多个不同 cardNO 查询账户详情、命中不存在的归属关系；WAF/风控对跨用户访问告警。
