---
id: web-generic-auth-detail-key-and-teamid-idor-enumeration
title: 详情 key 与团队 teamId 数值参数水平越权：遍历读取他人业务数据与全部团队信息
type: scenario
domain: web
path: web/generic/auth
technique: numeric-key-teamid-idor-enumeration
tags:
- idor
- horizontal-privilege
- enumeration
- spring
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V865
  verified_at: '2026-11-16T16:41:12+08:00'
  notes: 已对照原文与图05/06/07/09/10核对：detail.shtml?key=1 返回业务详情、key 为空触发 Spring 栈报错（图07），getReqsByTeamId?teamId=10 返回成功 JSON（图09 缺参数报错、图10 带 teamId 成功），两个数值参数均无归属校验，水平越权成立。原文未具名产品/版本，未设 affected_versions；无 CVE、无 sources/source_url；未复跑
url: /docs/web/generic/auth/web-generic-auth-detail-key-and-teamid-idor-enumeration/
draft: false
kb_aliases:
- detail.shtml key 越权
- getReqsByTeamId teamId 越权
- 数值参数水平越权
- IDOR 遍历团队信息
---

## 一句话结论

平台的 `/detail.shtml?key=<id>` 与 `/productReq/getReqsByTeamId?teamId=<id>` 只按数值参数查数据、不校验资源归属，登录用户改小数值即可遍历他人详情与全部团队信息。

## 原理

- `key`/`teamId` 为自增/可枚举数值，接口直接按该值查库并返回；服务端没有把查询条件绑定到当前会话的用户/租户。
- 去掉 key 参数时触发 Spring 报错页，说明参数缺失路径同样未处理。

## 触发条件

- 接口需登录或可未授权访问；资源标识为可枚举的数值；服务端仅按标识查询。

## 利用步骤

1. 从页面链接收集 `detail.shtml?key={{id}}` 模板。
2. 依次修改 key=1,2,3... 观察返回的他人详情。
3. 对 `getReqsByTeamId` 同理遍历 teamId，获取所有团队与需求信息。
4. 用泄露信息中的管理员/接口线索衔接越权接口测试。

## PoC

```http
GET /detail.shtml?key=1 HTTP/1.1
Host: target

GET /productReq/getReqsByTeamId?teamId=10 HTTP/1.1
Host: target
```

## 变体与关联

- 与库内通用 IDOR 卡同类；本卡记录该平台两个具体端点的遍历效果。

## 检测与防御

- 查询绑定当前会话用户/租户；对资源标识做归属校验；限制批量枚举频率。
