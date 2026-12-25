---
id: web-generic-race-condition-purchase-limit-concurrency-bypass
title: 并发竞争绕过购买数量上限（限购）：多请求同时通过库存/已购数量检查，超限买入
type: scenario
domain: web
path: web/generic/race-condition
technique: race-condition-purchase-limit-concurrency-bypass
tags:
- web
- race-condition
- business-logic
- purchase-limit
- concurrency
- toctou
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1419
  verified_at: '2026-12-20T11:02:01+08:00'
  notes: 已对照原文核对：限购 5 个、并发脚本 multiprocessing.Pool(20) 大量 POST /buylt 超买（原文称买到 20 个）与原文一致；服务端检查-更新非原子为常规推断且原文未给服务端实现，卡内已注明并记 confidence=medium。未实际复现。
url: /docs/web/generic/race-condition/web-generic-race-condition-purchase-limit-concurrency-bypass/
draft: false
kb_aliases:
- 并发绕过限购
- 限购竞争条件
- 并发超买
- 抢购并发超限
- 购买上限 TOCTOU
---

## 一句话结论

购买接口按「用户已购数量 < 上限」做校验、再增加已购数量时，检查与写入不是原子操作；攻击者用多进程/多线程会话并发同时提交多个购买请求，多个请求都会读到「未达上限」而通过校验，最终买入远超上限的数量（原文限购 5，个并发买到 20 个）。

## 原理

- 典型实现：`if 用户已购数量 < 5: 用户已购数量 += 购买数量; 扣款`。读、判、写在并发下交错执行：N 个并发请求在同一时刻都读到「< 5」→ 都通过 → 都写入，形成超买。
- 与客户端限购不同（改包即可），本场景服务端确实有上限校验，但缺少原子性（无锁、无事务、无数据库原子条件更新如 `UPDATE ... WHERE bought < 5`）。
- 原文使用 Go 的并发 Web 应用，购买接口为 `POST /buylt`，带 `go_iris_cookie` 会话 Cookie；脚本用 `multiprocessing.Pool(processes=20)` 并发 `apply_async` 大量请求（`range(0xff)` 个）。
- 超买来的 大辣条 可继续用于兑换/合成（原文 5 个大辣条换 1 个超级大辣条），为后续整型溢出等步骤备货。

## 触发条件

- 服务端按「已购数量」限制购买，检查与更新非原子（非事务/无锁/非条件更新）。
- 服务端能并发处理同一账号的多个请求（无按用户串行化）。
- 攻击者持有效会话 Cookie，可并发重放购买请求。

## 利用步骤

1. 抓取购买请求（URL、参数、Cookie）。
2. 用多进程/多线程同时发送大量相同请求（`multiprocessing.Pool` + `apply_async`）。
3. 统计账号已购数量/库存变化，确认超过上限（原文买到 20 个，上限 5）。
4. 将超买的商品用于兑换或下一阶段利用。

## PoC

```python
import multiprocessing, requests

url = 'http://target/buylt'
cookie = '<go_iris_cookie>'
headers = {'Cookie': 'go_iris_cookie=' + cookie}

def main():
    k = requests.post(url, headers=headers)
    print(k.content)

if __name__ == '__main__':
    pool = multiprocessing.Pool(processes=20)
    for i in range(0xff):
        pool.apply_async(main)
    pool.close()
    pool.join()
```

## 变体与关联

- 关联：`[[web-generic-purchase-quantity-limit-client-side-only-bypass]]`（限购只在前端校验，属另一种绕过，非并发）。
- 关联：`[[web-generic-race-condition-sms-rate-limit-concurrency-bypass]]`、`[[web-generic-race-condition-transaction-status-toctou-limit-bypass]]`（同为并发绕过限额/频控的 TOCTOU）。
- 边界：原文只说明「存在竞争」并给出并发脚本，没有服务端实现与返回截图，机制为按常规「检查-更新」非原子推断，confidence 记 medium。

## 检测与防御

- 服务端把限购校验做成原子操作：数据库条件更新（`UPDATE ... SET bought=bought+N WHERE uid=? AND bought+N<=5`）、行锁/事务或 Redis 原子计数/分布式锁。
- 按用户串行化购买请求；幂等键防重放。
- 监控同一账号短时间大量并发购买请求与已购数量超限异常。
