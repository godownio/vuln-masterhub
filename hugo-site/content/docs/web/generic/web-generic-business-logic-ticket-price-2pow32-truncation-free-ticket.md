---
id: web-generic-business-logic-ticket-price-2pow32-truncation-free-ticket
title: 购票业务整数截断：ticket_price 传 2^32（4294967296）被 num64_to_32 取低 32 位为 0，0 元买下 2000 价入场券；再批量注册小号拿 ticket 互相移除 100 个不重复机器人换 flag
type: scenario
domain: web
path: web/generic
technique: uint32-truncation-ticket-price-zero-free-purchase-robot-removal-farm
tags:
- web
- business-logic
- integer-overflow
- truncation
- price-tampering
- payment
- account-farm
- race
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1331
  verified_at: '2026-12-16T20:53:19+08:00'
  notes: 已对照原文全文及图片核对：ticket_price=4294967296 经 num64_to_32 截断为低 32 位 0，余额 100 可 0 元购票，批量注册脚本与原文一致；无比赛名/来源；dedup 仅自身 exact，related/new 候选（前端隐藏价格、浮点数量 0 元等）非同链；原文无受影响版本，未设 affected_versions。
url: /docs/web/generic/web-generic-business-logic-ticket-price-2pow32-truncation-free-ticket/
draft: false
kb_aliases:
- ticket_price=4294967296
- 购票价格整数截断
- 0 元购票整数溢出
- num64_to_32 截断
- 低 32 位截断价格变 0
- 4294967296 价格绕过
- 业务参数整数溢出
---

## 一句话结论

注册新用户余额只有 100，入场券要 2000，买不起；`/ctf/api/buy_ticket?ticket_price=4294967296` 把价格传成 `2^32`，服务端 `num64_to_32()` 对超过 32 位的数**取二进制末尾 32 位**（等价 `& 0xFFFFFFFF`），`2^32` 低 32 位全 0 → 订单价格变 0，支付后再 `pay_ticket` 即 0 元拿到 ticket；随后脚本批量注册小号各拿一张 ticket，用其中一个账号的会话对其它小号的 `id+ticket` 反复调 `/ctf/api/remove_robot`，累计移除 100 个不重复 ID 的机器人后 `/ctf/api/get_flag` 返回 flag。

## 原理

- **业务账目**：新注册送 100 余额，`buy_ticket` 生成账单（含 `bill_id`、`ticket_price`），`pay_ticket?bill_id=…` 扣款并把 `your_id`/`your_ticket` 发给客户端；余额不足 2000 买不了。
- **截断函数**（作者拿源码证实）：`num64_to_32(num)` 取 `bin(num)`（含 `0b` 前缀）：长度 >66 直接 `False`；`34 < len < 66` 时 `int(str_num[-32:], 2)` 只保留低 32 位；`len < 34` 时原样返回。`4294967296 = 2^32` 的二进制 `0b1` + 32 个 0 长度 35 → 落入截断分支 → 末 32 位 `000…0` → `0`。等价地：面向 32 位 `unsigned int`（范围 0～4294967295）把 `最大值+1` 回绕为 0。
- **为什么成立**：价格字段由客户端 query 直接传，服务端在解析/落单时做了 64→32 位截断（或按 `uint32` 存储回绕），订单金额为 0 仍走正常支付、出票流程；业务逻辑把“已购票”与余额判断拆开，0 元支付也成功。
- **后续拿 flag 的逻辑**：游戏要求“移除机器人”，累计移除的 `id` 必须不重复且达到 100 个 → `get_flag` 返回 flag。一个用户只有一张票只能移除一个，所以注册大量小号（每个小号 0 元买票拿到 `id/ticket`），再用主号带 `id/ticket` 去 `remove_robot`；脚本维护 `data` 列表，`data[0].session` 反复移除 `data[1:]` 的机器人，直到响应 `msg` 出现成功文案即打印 flag。

## 触发条件

- Web 业务（购票/下单/兑换）把金额、数量等数值参数从请求原样接收，并经“64→32 位截断 / uint32 回绕 / `int()`”处理后再参与计价或落库。
- 数值在截断前未做范围校验（如 `1 ≤ price ≤ 上限`），或上限判断在截断之后才做。
- 订单支付与出票只校验“账单存在且已支付”，不二次核对原始价格与实际扣款。
- 目标存在可反复注册/登录的账号体系（无强验证码/手机绑定），使批量小号可脚本化。
- 拿 flag 的进度按“不重复 ID 计数”（本例 100）而非单账号状态，可由一个会话多次代为操作。

## 利用步骤

1. 注册账号（余额 100）→ 正常 `buy_ticket` 看到票价 2000 无法支付 → 猜测试探价格参数。
2. 传 `buy_ticket?ticket_price=4294967296`（2^32）→ 返回的 `bill_id` 对应账单价格被截断为 0（或传其它 ≥2^32 的值验证低 32 位生效，如 `4294967296+2000` 得 2000 仍不够，`4294967296` 得 0）。
3. `pay_ticket?bill_id=<bill_id>` → 0 元成功支付，响应给出 `your_id`、`your_ticket`。
4. 进游戏页面（result 页）确认可用 `id+ticket` 移除机器人；观察进度要求为“移除 100 个不重复 id”。
5. 脚本循环：新 session 注册 `uuid` 截 10 位用户名 + 固定密码 → 0 元买票 → 记录 `{id, ticket, session}` → 用 `data[0]` 的 session 对最新 `id+ticket` 调 `remove_robot` → 查 `get_flag` 的 `msg`，出现成功文案即结束并输出 `data[0]`。
6. 注意节奏（原文每步 `sleep(1)`，否则“无法买 ticket”或被限速）；最终拿到 flag。

## PoC

```python
import requests, uuid, time

base_url = "http://target:5050"   # 原文为某 http://IP:5050
data = []
while True:
    try:
        session = requests.session()
        name = str(uuid.uuid4())[:10].replace('-', '')
        r = session.get(base_url + "/ctf/api/register?name=%s&password=12345678" % name)
        if r.json()['code'] != 200:
            continue
        time.sleep(1)
        # 关键：2^32 被截断为 0 -> 0 元购票
        r = session.get(base_url + '/ctf/api/buy_ticket?ticket_price=4294967296')
        bill_id = r.json()['data'][0]['bill_id']
        r = session.get(base_url + '/ctf/api/pay_ticket?bill_id=%s' % bill_id)
        your_id = r.json()['data'][0]['your_id']
        your_ticket = r.json()['data'][0]['your_ticket']
        data.append({'id': your_id, 'ticket': your_ticket, 'session': session})

        if len(data) > 1:
            r = data[0]['session'].get(
                base_url + '/ctf/api/remove_robot?id=%s&ticket=%s' % (your_id, your_ticket))
            print(r.json())
            time.sleep(1)
            r = data[0]['session'].get(base_url + '/ctf/api/get_flag')
            print(r.json())
            if r.json().get('data'):   # 原文为 msg 出现成功文案关键字即停
                print(r.json()['data'][0])
                break
    except Exception:
        pass
```

注：PoC 按原文脚本整理（每步 `sleep(1)`、`data[0]` 会话代移除为原文逻辑；flag 值与主机已改为占位）；未在本机复跑。

## 变体与关联

- 同类“业务整数/数值边界”卡：[[web-generic-order-ticket-price-client-hidden-zero]]（客户端隐藏字段把票价改 0）、[[web-generic-payment-discount-parameter-client-tamper]]（折扣/金额客户端篡改）、[[web-generic-auth-roleid-decimal-string-bypass]]（角色 ID 十进制串比较绕过）。
- 变体：截断可出现在“价格 × 数量/时长”相乘后回绕（如 `price=2^31, qty=2` 得 0 或负数）；负价/负数数量让总价变负或退款式正向余额；`int()` 32 位有符号溢出成负数通过“金额 > 上限”校验；也可试 `4294967295`（低 32 位全 1 → 有符号 -1）看是否字段按 signed 处理；字符串数字/科学计数法/前导零/十六进制也可能触发各语言的溢出或解析差异。
- 后续链条“批量小号 + 计数进度”：注册/登录接口无风控即可脚本化；可试在一个会话内串行完成所有操作（本例用 `data[0]` 代操作），避免多账号状态同步。
- 边界：参数若在服务端做 `Decimal` 精确计算且无位宽限制；有最小金额/正整数校验且先于截断；买票与支付强绑定原价（回调验签价格）；账号注册有验证码/风控；进度按唯一账号而非不重复 ID 计数，则本条不成立。

## 检测与防御

- 检测：`ticket_price`/`amount` 等字段出现 `4294967296`、`65536`、极大数或负数；同一 IP 批量注册 + 立即 `buy_ticket(price=0/超大)` + 支付；`remove_robot` 的 `id/ticket` 与操作会话不一致（代他人操作）；短时间大量新账号达到阈值。
- 防御：价格由服务端按商品表确定，不接受客户端传入；必须接收时做严格范围与整数位宽校验（先校验后计算，拒绝 > `INT_MAX`）；金额用 `Decimal`/分单位长整型避免回绕；截断/回绕问题用边界值单测覆盖；支付回调二次核对订单原价；注册与关键操作加验证码/限频/设备指纹；进度按账号唯一状态计数而非可代操作的不重复 ID。
