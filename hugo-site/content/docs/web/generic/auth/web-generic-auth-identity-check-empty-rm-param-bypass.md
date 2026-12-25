---
id: web-generic-auth-identity-check-empty-rm-param-bypass
title: 身份关系校验空值绕过：rm 传非己角色返回 302，置空 rm= 后校验被跳过并正常返回数据
type: scenario
domain: web
path: web/generic/auth
technique: identity-relation-check-empty-parameter-skip
tags:
- web
- auth
- authorization
- broken-access-control
- empty-value
- bypass
- parameter-tampering
- business-logic
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V943
  verified_at: '2026-11-18T02:07:25+08:00'
  notes: 已对照原文与图06-07核对：图07 为 GET ?userId=20041750&menuRole=SYS004&roleNo=SYS004&cal=381&rm=SYS001 → 302；原文空值绕过请求为 userId=1&menuRole=SYS004&roleNo=SYS004&cal=381&rm= 正常返回，与卡一致。已修正卡中“保持 userId 不变”的错误表述（原文两请求 userId 不同，按原文保留）。校验源码未公开，fail-open 分支为按现象推断，卡内已注明。dedup 无同链卡。未验证点：未复跑；原文未声明系统/版本，未设 versions；frontmatter 无 sources。
url: /docs/web/generic/auth/web-generic-auth-identity-check-empty-rm-param-bypass/
draft: false
kb_aliases:
- rm 参数置空绕过
- 身份关系校验绕过
- 空值跳过鉴权
- 校验参数为空即放行
- 修复后二次绕过
---

## 一句话结论

厂商给越权接口补上“登录者身份关系校验”后，请求里的对比参数 `rm` 传入非本人角色（如 `SYS001`）会被 302 拒绝；但把 `rm` 置为空串 `rm=`（其余越权参数保持同形）后，校验逻辑把空值当成“无需校验/不比对”而放行，接口恢复返回正常数据，原本的越权仍然成立。

## 原理

- **修复方式决定绕过面**：补丁在接口入口增加了“请求中的角色/身份参数必须与当前登录者身份关系匹配”的检查，实现上常见为 `if (rm != null && !rm.equals(expected)) redirect(302)` 之类的分支——只对非空值做比对。
- **攻击者可以主动制造“空”**：`rm=`（空串）、删除参数、传 `null`/`0` 等都属于客户端可控输入；当校验把空值解释为“未提供/跳过检查”时，就越过了新加的防护。
- **校验与业务分离不彻底**：校验失败返回 302，但空值分支直接进入业务查询；业务接口本身仍按 `userId`/`roleNo` 等参数返回数据，所以一旦校验被跳过，越权立即恢复。
- **为什么算二次绕过**：修复后原方法（直接改角色值）确实会 302，说明防护生效；改变对比参数的取值形态后防护失效，说明校验是 fail-open（失败开放）而非默认拒绝。

## 触发条件

- 存在“请求参数与登录者身份关系比对”的校验逻辑，且对空串/缺失值没有显式拒绝。
- 被保护的接口在通过（或跳过）校验后仍按客户端参数返回数据。
- 攻击者知道接口参数名（如 `rm`）及被校验的业务参数（`userId`、`menuRole`、`roleNo`、`cal`）。

## 利用步骤

1. 修复后用原方法重放存在越权的请求，确认被拦截：如 `userId=20041750&menuRole=SYS004&roleNo=SYS004&cal=381&rm=SYS001` 返回 302 跳转。
2. 把 `rm` 的值去掉。原文绕过请求为 `userId=1&menuRole=SYS004&roleNo=SYS004&cal=381&rm=`（其中 `userId` 与上一步拦截请求的 20041750 不同，按原文保留），`menuRole`/`roleNo`/`cal` 与上一步同形。
3. 重放请求，响应不再 302 而直接返回业务数据，越权访问恢复。
4. 继续尝试其他“空”形态（删除 rm、`rm=null`、`rm=0`、`rm[]=`、重复参数）确认校验对哪些形态放行。

## PoC

```http
# 修复后：rm 为非本人角色 → 302 拦截（原文截图）
GET /<app>/<api>?userId=20041750&menuRole=SYS004&roleNo=SYS004&cal=381&rm=SYS001 HTTP/1.1
Host: <target>
Authorization: <普通账号 JWT>
HTTP/1.1 302 Found

# 空值绕过：rm 置空 → 200 返回数据（原文请求形态）
GET /<app>/<api>?userId=1&menuRole=SYS004&roleNo=SYS004&cal=381&rm= HTTP/1.1
Host: <target>
Authorization: <普通账号 JWT>
HTTP/1.1 200 OK
```

原文未公开校验源码，具体分支逻辑按 302 与空值放行的现象推断；参数值已脱敏。

## 变体与关联

- 与“找回密码密保答案置空绕过”同属空值语义缺陷，本卡对象是身份关系校验参数。
- 常见“空”变体：参数缺失、空串、`null`、`0`、数组/对象类型混淆、重复参数取首/取尾、空白字符；与 HPP（HTTP 参数污染）结合可能同时触发校验与业务取不同值。
- 关联同篇文章的角色参数篡改卡：前者利用客户端角色参数拿到管理员权限，本卡是其修复后 check 的绕过方式。

## 检测与防御

- 鉴权/身份校验默认拒绝（fail-closed）：空值、缺失、类型不符、重复参数一律视为校验失败并 302/403。
- 身份与角色从服务端会话/JWT 获取，不依赖客户端参数；确需参数时与当前用户记录做服务端查询比对。
- 回归测试覆盖空值、`null`、`0`、数组、重复参数等边界；对 302 与 200 的行为差异做自动化检测。
