---
id: web-php-framework-laravel-update-request-all-mass-assignment-amount-balance
title: Laravel 资料更新接口 update($request->all()) 批量赋值：把表单字段名从 name 改成 amount 等敏感列即可改余额/自助充值
type: scenario
domain: web
path: web/php/framework
technique: laravel-eloquent-update-request-all-mass-assignment-amount
tags:
- php
- laravel
- eloquent
- mass-assignment
- overposting
- business-logic
- amount
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1500
  verified_at: '2026-12-22T02:54:20+08:00'
  notes: 已对照原文核对：/shop/3 改 4 触发未关调试错误泄露 buy(Request $request) 源码（Item::find、Info::find(Auth::id())->amount、balance>=prize 返回 item->note）；余额列 amount；infomation 页把表单 name 字段改为 amount 提交实现充值；后端 update($request->all()) 为原文推测、fillable/guarded 说明、以及原文未给更新端点 URL 已在卡内注明，均与原文一致。dedup 与订单 status/quantity 退款、PHP 数组参数覆盖等批量赋值卡区分成立。
url: /docs/web/php/framework/web-php-framework-laravel-update-request-all-mass-assignment-amount-balance/
draft: false
kb_aliases:
- Laravel 批量赋值 改余额
- update($request->all()) 批量赋值
- Eloquent mass assignment amount
- 表单字段名改 amount 充值
- Laravel mass assignment 越权改字段
- fillable guarded 未定义 批量赋值
---

## 一句话结论

Laravel 应用把「更新个人资料」实现为 `Info::where('id', Auth::id())->update($request->all())`（Model 无 `$fillable`/`$guarded` 白名单，控制器也不做 `only()`/校验），表单界面虽然只展示 `name` 一个字段，但攻击者把请求里的参数名改成同一用户表里的敏感列（如 `amount` 余额）并提交，就能把余额改成任意值，再购买原本买不起的受限商品（示例中直接买出 flag）。

## 原理

- **批量赋值（mass assignment / over-posting）**：Laravel/Eloquent 的 `update($array)`、`fill($array)` 会把数组里的每个键当作列名赋给模型再 UPDATE。只有模型声明了 `$fillable` 白名单（或 `$guarded` 黑名单）才会过滤字段；没有声明时任意列都会被写入。控制器若直接传 `$request->all()`，请求里多出来的键也会进模型。
- **本案的触发面**：注册/登录后进入 `infomation` 资料页，表单只有 `name` 等普通字段，提交到更新接口。把参数名 `name` 改成 `amount`（同表的余额列）后提交，控制器执行 `update($request->all())`，`amount` 列被设置成提交的值——余额被充值。
- **为什么知道有 amount 列**：把商店购买接口的 id 改大（如 `/shop/3` → `/shop/4`）触发了没关的调试错误页，源码泄露了 `buy(Request $request)`：`$item = Item::find($itemId); $prize = $item->prize; $balance = Info::find(Auth::id())->amount; if ($balance >= $prize) { return view('message', ['message' => $item->note]); }`。可见余额字段叫 `amount`，余额 ≥ 价格即返回商品 note（flag）。
- **为什么会成立**：Laravel 的 Eloquent 默认不对未声明 fillable 的模型做属性白名单；`$request->all()` 包含全部请求参数（不论前端表单有没有显示该字段）；后端没有对它做 `$request->only([...])` 或 FormRequest 校验，于是客户端可以提交任意列名。
- **同源问题**：权限/角色类列（`role`、`is_admin`、`vip`）或其他业务列（`balance`、`price`、`status`）同样可被一次赋值改掉——本质是「用请求参数名直接控制数据库列」。

## 触发条件

- Laravel 应用存在资料/资料更新、账户设置类接口，控制器使用 `update($request->all())` / `fill($request->all())->save()`，且没有 `$request->only(...)`/`validated()` 白名单。
- 对应 Model 未声明 `$fillable`（或 `$guarded = []` 放开），敏感列可被 fill。
- 接口以当前登录用户的记录为目标（`where('id', Auth::id())`），无需越权但可改自己记录上的敏感列。
- 存在依赖该列的后续业务（余额购买、会员、角色鉴权等），且攻击者能拦截或直接构造请求参数。

## 利用步骤

1. 登录后访问个人资料/信息页，抓包观察更新请求的 URL、方法与字段（例如 `name=xxx`）。
2. 从报错/调试源码或商城接口推断敏感列名（如 `amount`）；也可先试常见列名（role、is_admin、balance、credit）。
3. 把参数名改成目标列（如 `amount=1000000`）提交；请求里同时保留或去掉原 `name` 均可。
4. 回资料页或商城确认字段已被更新（余额够买），再调用购买接口 `GET /shop/<高价商品id>` 拿到商品 note/flag。
5. 同类思路可尝试把 `role`/`is_admin` 等列改成管理员值来提权，取决于后续是否有依赖这些列的鉴权。

## PoC

按原表单端点提交（原文未给具体 URL，以下以资料更新接口为例；参数名 `amount` 为原表单 `name` 字段改名的位置）：

```http
POST /infomation HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: <登录会话>

amount=1000000
```

推断的后端代码（原文推测）：

```php
public function update(Request $request)
{
    $user = Info::where('id', Auth::id())->update($request->all());
}
```

购买受限商品：

```http
GET /shop/<高价商品id> HTTP/1.1
Host: target
Cookie: <登录会话>
```

## 变体与关联

- **其它批量赋值案例**：订单更新接口改 `status`/`quantity` 拿退款见 `web-generic-mass-assignment-order-status-quantity-refund`；注册接口注入 `role` 管理员见 `web-generic-auth-user-create-role-mass-assignment-admin`；PHP 电商数组参数覆盖管理员的 CVE 见 `web-generic-auth-php-array-param-mass-assignment-admin-overwrite`；Spring `@RequestBody` 大量赋值见 `web-java-framework-spring-requestbody-mass-assignment-privilege-escalation`。
- **Laravel 其它要点**：若 Model 定义了 `$fillable` 白名单，则只有白名单内列可批量赋值，需看是否误放行敏感列；`$guarded = []` 等价于全放开。`updateOrCreate`、`firstOrNew($request->all())` 同样受影响。
- **探测辅助**：调试模式/错误页泄露源码（本例通过 `/shop/<异常 id>` 触发）可直接给出列名与代码逻辑。

## 检测与防御

- **代码侧**：控制器改用 `$request->only(['name','email'])` 或 `$request->validated()`（FormRequest 规则）；Model 声明 `$fillable` 白名单（或 `$guarded` 保护敏感列）；永远不要把 `$request->all()` 直接传给 `update()`/`fill()`。
- **业务侧**：余额、角色、状态等字段只能由服务端专用逻辑修改（如支付回调、管理员操作），不要出现在通用更新接口的可写列里。
- **运行/配置**：生产环境关闭 `APP_DEBUG`，避免错误页泄露源码/列名。
- **检测**：资料更新请求里出现非表单字段（不在前端表单声明列表的参数名），尤其是 `amount`、`balance`、`role`、`is_admin`、`status` 等；同一会话内余额/角色字段从非支付渠道发生变更；审计日志记录请求参数名与更新列名的差异。
