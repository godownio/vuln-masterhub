---
id: web-generic-auth-roleid-decimal-string-bypass
title: 权限更新接口禁改 roleId=1 被小数形式绕过："1.0"/"1.2" 通过校验、下游按数值截断落成管理员角色
type: scenario
domain: web
path: web/generic/auth
technique: roleid-decimal-string-numeric-coercion-privilege-escalation
tags:
- web
- auth
- authorization
- privilege-escalation
- parameter-tampering
- type-coercion
- numeric-bypass
- role
- rest-api
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1163
  verified_at: '2026-12-13T14:27:47+08:00'
  notes: 已对照原文与截图核对：roleId 1.0 与 1.2 两次请求均返回 200，随后访问 flag 接口成功；后端截断位置无源码确认，维持 low confidence 并已在卡内写明
url: /docs/web/generic/auth/web-generic-auth-roleid-decimal-string-bypass/
draft: false
kb_aliases:
- roleId 1.0 越权
- 角色 ID 小数绕过
- 权限更新数值绕过
- 1.x 越权
- roleId 类型混淆
- 小数角色 ID 提权
---

## 一句话结论

用户自助接口 `POST /api/v1/users/updatePermission` 禁止把 `roleId` 改成 1（管理员），但只拦截整数形式的 `1`：提交字符串 `"1.0"`、`"1.2"` 等小数形式时校验通过并返回 200，下游按数值/整数转换把角色落成 1，随后重新登录即可访问 `/api/v1/secret/flag/flag` 等管理员接口，形成垂直越权。

## 原理

- **校验与使用对同一个值的解释不一致**：接口在更新权限前会检查 `roleId` 是否被允许（实测 2/3/4 可改、1 被拒），但该检查是按字符串或整数语义做的；传入 `"1"` 被拒，而 `"1.0"`、`"1.2"` 不等于字符串 `"1"`，校验分支不命中，请求被接受。
- **下游的数值转换**：角色字段在持久化/加载时按整数处理（如 ORM/数据库把 `1.0`、`1.2` 截断为 1，或代码用数值转换取整），于是攻击者账号最终拿到 roleId=1 的管理员角色。原文未给出后端源码，具体截断发生在校验后、落库/读取的哪一步无法确认，但两次小数请求均返回成功且随后获得 flag，实测行为与“字符串比较拦截 + 整数截断生效”一致。
- **为什么能形成完整越权**：权限判断只信任数据库中的角色值；只要写进去的值在业务读取时等价于 1，登录后的鉴权就按管理员放行，接口层对“1”的拦截形同虚设。
- **同类模式**：任何“DTO 字段为字符串/浮点、下游为整数/枚举”的权限字段都可能出现这种解析差异——`1.0`、`1e0`、`01`、`1 ` 等在部分语言/框架中会被接受并转换。

## 触发条件

- 存在用户自助更新权限/角色的接口（本例 `updatePermission`），且服务端明确禁止普通用户把角色改为管理员（roleId=1）。
- 该字段在请求体中允许字符串形式（JSON `"roleId":"1.0"`），校验未强制整数类型/枚举白名单。
- 下游角色存储或读取路径会把小数形式转换成整数 1（具体位置：数据库列、ORM 映射或代码强制转换，需按目标确认）。
- 管理员接口（如取 flag）仅按角色值鉴权。

## 利用步骤

1. 注册普通用户并登录，记下 `userId` 与初始 `roleId`。
2. 用 Burp/Swagger 调用 `POST /api/v1/users/updatePermission`，先以 `"roleId":"2"`、`"3"`、`"4"` 确认业务允许范围，`"1"` 被拒，说明目标在防管理员角色。
3. 把 `roleId` 改成字符串小数 `"1.0"`（或 fuzz `1.x`：`1.2` 等），观察返回 200、`code:200`。
4. 重新登录/刷新会话，访问 `GET /api/v1/secret/flag/flag`；若返回管理员数据（如 flag），越权完成。
5. 若 1.0 未生效，fuzz 更多等价形式（`1.00`、`1e0`、`01`、`1.5`），并对比登录后返回的角色值定位截断位置。

## PoC

```http
POST /api/v1/users/updatePermission HTTP/1.1
Host: target
Content-Type: application/json
Cookie: JSESSIONID=<普通用户会话>

{"userId":"<自己的userId>","roleId":"1.0"}
```

```http
POST /api/v1/users/updatePermission HTTP/1.1
Host: target
Content-Type: application/json
Cookie: JSESSIONID=<普通用户会话>

{"userId":"<自己的userId>","roleId":"1.2"}
```

两次请求均可能返回 `{"code":200,"message":"OK",...}`；随后：

```http
GET /api/v1/secret/flag/flag HTTP/1.1
Host: target
Cookie: JSESSIONID=<重新登录后的会话>
```

返回 `{"code":200,"data":{"key":"flag","value":"<flag>"}}`。原文实测 `1.0`、`1.2` 均可成功提权并取得 flag。

## 变体与关联

- **角色参数直接篡改**：`[[web-generic-auth-roleid-roleids-parameter-tampering-admin]]` 是接口完全不校验角色参数、直接信任客户端 `roleId/roleIds`；本卡的区别是存在“禁止改 1”的检查，靠数值/字符串解析差异绕过。
- **字符串归一化绕过**：`[[web-generic-auth-json-invalid-unicode-surrogate-role-truncation]]` 用非法 Unicode 代理项让角色名在校验与使用时归一化不一致；本卡是数值形变（1.0/1.x）导致同一字段的解释不一致，同属“校验侧与使用侧解析差异”家族。
- **缺失角色校验**：`[[web-generic-auth-admin-users-role-grant-missing-role-check]]` 为纯缺失检查，作为对照。

## 检测与防御

- **修复**：角色字段强制为整数类型并使用枚举白名单校验（只允许业务允许的角色值），拒绝任何小数/科学计数/前导零等非规范形式；服务端禁止普通用户发起管理员角色赋值，管理员角色只能由后台受控流程授予。
- **数据层**：角色列使用整型 + 约束；写入前做严格类型转换并校验转换前后值一致（`parse` 后回写比较）。
- **检测**：审计 `updatePermission` 等角色变更请求中 `roleId` 含 `.`、`e`、前导零/空白等非规范值的调用（返回 200 即为高危）；监控普通账号角色变为管理员的变更与随后对敏感接口的访问。
