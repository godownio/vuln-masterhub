---
id: web-generic-points-exchange-creditout-minibalance-parameter-tamper
title: 某 Java 论坛系统积分兑换逻辑漏洞：SpringMVC 直接绑定 creditOut/miniBalance 参与校验，负值+极小阈值令 user.getPoint()-creditOut>miniBalance 恒真，GET/POST 均可改积分
type: scenario
domain: web
path: web/generic
technique: points-exchange-creditout-minibalance-condition-tamper
tags:
- web
- business-logic
- parameter-tampering
- points
- spring-mvc
- java
- logic-flaw
- negative-value
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T13:54:04+08:00'
  notes: 已对照原文文字核对：SpringMVC 直接绑定 creditIn/creditOut/creditOutType/miniBalance/password、判断式 user.getPoint()-creditOut>miniBalance、负 creditOut 与极小 miniBalance 令条件恒真、GET/POST 均可改积分，与原文一致；原文 PoC 的产品路径前缀已按匿名化要求替换为 <app>，演示口令保留；外链图均未下载（截图未本地化），卡内已注明；affected_versions 原文未标注，不设置。
url: /docs/web/generic/web-generic-points-exchange-creditout-minibalance-parameter-tamper/
draft: false
kb_aliases:
- 积分兑换参数篡改
- creditExchange.jspx
- creditOut 负数刷分
- miniBalance 校验恒真
- SpringMVC 参数绑定 逻辑漏洞
- 积分兑换校验条件绕过
---

## 一句话结论

某 Java 论坛系统的积分兑换接口 `/member/creditExchange.jspx` 用 SpringMVC 直接绑定 `creditIn/creditOut/creditOutType/miniBalance/password` 等请求参数，服务端仅用 `if(user.getPoint()-creditOut>miniBalance){balance=true}` 判断是否允许兑换，既不校验前端 ajax 算出的兑换关系，也不限制参数符号/范围；提交 `creditOut=-27600&miniBalance=-10000000`（负的支出与极小的下限）让不等式恒真，GET/POST 均可任意修改用户积分。

## 原理

- **SpringMVC 参数直接绑定**：控制器方法签名 `creditExchange(Integer creditIn, Integer creditOut, Integer creditOutType, Integer miniBalance, String password, HttpServletRequest request, HttpServletResponse response)` 把请求参数按名绑定为方法入参，`creditIn/creditOut/miniBalance` 都是攻击者可控的普通请求参数。
- **校验表达式直接使用客户端参数**：原文给出的判断是 `if(user.getPoint()-creditOut>miniBalance){balance=true}else{flag=1;}`——从 User 对象取当前积分，减去客户端提交的 `creditOut`（支出积分），再与客户端提交的 `miniBalance`（余额下限）比较。正常设计里“兑换需要多少积分”由 ajax 到后台计算，但提交时没有验证这个计算结果有没有被客户端改过。
- **令条件恒真**：取 `creditOut` 为负数（如 `-27600`），则 `user.getPoint()-creditOut = point+27600` 变大；再把 `miniBalance` 取为极小的负数（如 `-10000000`），不等式在任何积分下都成立，`balance=true`，兑换逻辑继续执行。
- **原文 PoC**：`http://localhost/<app>/member/creditExchange.jspx?creditIn=26&creditOut=-27600&creditOutType=1&miniBalance=-10000000&password=wooyun`（原文部署路径前缀为产品名，已按匿名化要求替换为 `<app>`），原文明确“通过 GET 或者 POST 方式都能恶意修改用户的积分”。
- **危害**：可任意增加积分（`creditIn`）、用负的 `creditOut` 反向加积分或绕过兑换门槛；积分可兑换实物/权益时进一步放大。

## 触发条件

- 存在积分兑换接口，兑换参数（支出积分、门槛/余额下限等）由客户端提交并直接参与服务端校验。
- 服务端不校验客户端提交的兑换关系（如 ajax 计算结果）与商品/兑换项是否匹配，也不对参数做符号与范围校验。
- 已登录用户会话；`password` 参数可被正确绑定（原文 PoC 中 `password=wooyun`，应为业务/演示口令）。

## 利用步骤

1. 正常走一遍积分兑换流程，抓包记录所有参数（`creditIn`、`creditOut`、`creditOutType`、`miniBalance`、`password`）。
2. 分析后端校验表达式，确认哪些参数参与比较/判断。
3. 将支出参数改为负数、将门槛/下限参数改为极小值，使校验恒真。
4. 用 GET 或 POST 提交构造的 URL，观察积分变化。
5. 验证积分被任意修改后停止测试，避免影响真实业务数据。

## PoC

原文给出的构造 URL（GET 或 POST 均可）：

```http
GET /<app>/member/creditExchange.jspx?creditIn=26&creditOut=-27600&creditOutType=1&miniBalance=-10000000&password=wooyun HTTP/1.1
Host: localhost
```

说明：原文未说明 `creditIn`/`creditOut` 与积分增减的精确换算关系，仅给出上述 URL 与“能恶意修改用户的积分”的结论；路径与口令为演示值，实际以目标为准。原文未提供响应截图（截图未本地化）。

## 变体与关联

- 对比 [[web-generic-points-mall-goodsid-points-parameter-tampering]]（信任客户端商品编号/抵扣积分，改商品档位或抵扣值）、[[web-generic-client-side-score-trust]]（信任客户端上报分数）、[[web-generic-payment-amount-tamper-no-order-binding]]（改支付金额）：本卡的根因是“校验表达式中的比较参数本身来自客户端”，用负值/极值让校验恒真，而不是改商品或改金额。
- 同类参数绑定：[[web-java-framework-spring-mvc-form-autobinding-entity-isadmin-mass-assignment]]（SpringMVC 表单自动绑定实体批量赋值）——同样是“请求参数直接进入业务逻辑”。
- 变体：`creditOut` 设为负数、`miniBalance` 设为极小值；也可尝试把 `creditIn` 改大或 `creditOut` 设为 0；`creditOutType` 切换兑换类型。
- 边界：若服务端对参数做非负/范围校验，或提交时重新计算兑换关系并与客户端值比对，则该手法失效。

## 检测与防御

- 服务端校验：兑换参数一律服务端计算/校验——`creditOut` 必须为正且等于兑换关系要求的数值，`miniBalance` 不由客户端提供；对参数做符号与范围校验。
- 业务一致性：提交时重新计算兑换关系并与 ajax 计算结果比对；兑换记录与积分流水审计。
- 检测：兑换请求中出现负值/极值参数（`creditOut<0`、`miniBalance` 极小或为负）；同一用户短时间高频兑换；积分异常增长。
- 防御：积分变更做审计与告警；兑换接口做幂等与频控。
