---
id: web-generic-auth-device-bind-client-deviceid-deviceno-oaoriginalid-idor
title: 微信公众号直饮水充值平台 binddevice 接口信任客户端 deviceid/deviceno/oaoriginalid：无归属校验的任意设备绑定/改绑 IDOR
type: scenario
domain: web
path: web/generic/auth
technique: device-bind-api-client-controlled-deviceno-horizontal-idor
tags:
- web
- idor
- bola
- horizontal-privilege-escalation
- business-logic
- api
- wechat-official-account
- device-binding
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1336
  verified_at: '2026-12-16T23:31:49+08:00'
  notes: 已对照原文全文与全部图片核对：/center/binddevice 请求 deviceid/deviceno/oaoriginalid 三参数释义（饮水机编号/绑定者编号/公众号id）、返回 code:1 成功、设备列表页多台设备及设置默认/删除设备按钮、越权绑定与越权支付订单描述均与原文及图 05/12/14 一致；无组件版本信息；dedup 复核 top 为自身、其余候选非同链。
url: /docs/web/generic/auth/web-generic-auth-device-bind-client-deviceid-deviceno-oaoriginalid-idor/
draft: false
kb_aliases:
- binddevice 越权绑定
- deviceid deviceno oaoriginalid 可控
- 饮水机越权绑定
- 设备绑定接口 IDOR
- 公众号设备绑定归属校验缺失
- 越权给别人支付订单
---

## 一句话结论

微信公众号直饮水充值平台的绑定设备接口 `/center/binddevice` 直接采信客户端传来的 `deviceid`（饮水机编号）、`deviceno`（绑定者/用户编号）和 `oaoriginalid`（公众号 id），未校验 `deviceno` 与当前会话用户的绑定关系，攻击者可把自己的设备绑到他人账号、或把他人设备绑到自己账号，越权绑定并可进一步越权给别人支付订单/占用设备。

## 原理

- 平台用 H5 页面挂在微信公众号下，用户在“设备列表”页点“绑定设备”时前端调用 `/center/binddevice?deviceid=<饮水机编号>&deviceno=<绑定者编号>&oaoriginalid=<公众号id>`，返回 `{"code":1,"msg":"成功",...}`。
- 三个身份/对象标识全部来自请求参数：`deviceid` 选定设备，`deviceno` 选定设备归属的账号，`oaoriginalid` 选定公众号租户；服务端没有把 `deviceno` 从会话/令牌中取，也没有校验设备与账号是否已绑定、请求者是否有权操作该设备。
- 因此改 `deviceno` 即可把他人的账号当作绑定目标（把自己的设备挂到别人名下），改 `deviceid` 即可把别人的设备挂到自己名下；绑定关系一旦写入，后续“设置默认/我要充值/设备信息”等业务都以绑定关系为准，产生越权支付、给他人代付或抢占设备导致其无法充值等业务影响。
- 之所以成立：这是典型的绑定对象 ID 与认证主体解耦（BOLA/IDOR）——接口把“操作者是谁”和“要绑定到谁”混为同一类客户端参数，缺少归属校验。

## 触发条件

- 攻击者已登录平台（公众号授权即可获得会话）。
- `/center/binddevice` 接口按请求参数 `deviceid`、`deviceno`、`oaoriginalid` 直接落库绑定关系，不校验 `deviceno` 属于当前登录用户。
- 设备编号、用户编号可枚举或可持有（如自己的编号、同事的编号、通过业务页面展示/遍历得到）。
- 公众号 id（oaoriginalid）可从自身请求或前端页面获取。

## 利用步骤

1. 在公众号内进入设备绑定/设备信息页，用代理抓到 `/index/deviceinfo` 与 `/center/binddevice` 请求，记录自己的 `deviceno`、`deviceid` 与 `oaoriginalid`。
2. 重放 `/center/binddevice`，把 `deviceno` 换为目标的用户编号、`deviceid` 换为目标设备编号，观察返回 `code:1 成功`。
3. 回到设备列表页确认新绑定出现（可“设置默认/删除设备”），即可对该设备进行“我要充值”等操作。
4. 反复更换 `deviceid` 批量把他人设备绑定到自己的 `deviceno`，或把自己的设备绑到他人 `deviceno`（越权给别人支付订单）；遍历/收集设备编号可批量占用。

## PoC

```http
GET /center/binddevice?deviceid=<他人饮水机编号>&deviceno=<自己或指定的用户编号>&oaoriginalid=<公众号id> HTTP/1.1
Host: target
Cookie: <微信 H5 登录会话>
X-Requested-With: XMLHttpRequest
Accept: application/json
```

```json
{"code":1,"msg":"成功","data":"","url":"...","wait":3}
```

绑定后设备列表出现该设备（带“设置默认 / 删除设备”按钮），即可对其执行充值/支付等后续业务操作。

## 变体与关联

- 变体：同类“绑定设备/绑定房间/绑定门店/绑定车辆”接口把归属方 ID 放在客户端参数里，都可按同一思路替换归属方 ID 做越权绑定或解绑。
- 变体：若 `deviceno` 采用顺序编号，可直接遍历批量把设备挂到攻击者账号（原文演示设备列表被批量添加至多台设备）。
- 关联：[[web-generic-auth-gin-body-userid-bola-horizontal-idor]]（请求体 user_id 越权）、[[web-generic-auth-coupon-id-parameter-tampering-idor]]（业务对象 ID 参数越权）。
- 边界：接口若从会话取用户编号、或校验设备仅能被一个租户/用户绑定时不成立。

## 检测与防御

- 修复：绑定接口的归属方（`deviceno`）必须取自服务端会话/令牌，禁止客户端指定；对 `deviceid` 校验归属、状态与租户（`oaoriginalid` 与会话一致）。
- 加固：绑定/解绑操作加二次确认与审计；设备编号不可枚举（随机长 ID）；同一设备重复绑定按唯一约束处理。
- 检测：同一账号短时间大量 binddevice 请求、deviceid 连续变化；绑定目标 deviceno 与会话用户不一致的请求；设备归属频繁变更。
