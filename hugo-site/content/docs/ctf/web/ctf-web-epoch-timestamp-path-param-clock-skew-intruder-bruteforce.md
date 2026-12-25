---
id: ctf-web-epoch-timestamp-path-param-clock-skew-intruder-bruteforce
title: 路径参数要求当前 epoch 时间戳：本地 time() 与服务器时钟有偏差，Burp Intruder 从本地时间戳 -100 逐秒递增爆破命中
type: scenario
domain: ctf
path: ctf/web
technique: epoch-timestamp-path-param-clock-skew-bruteforce
tags:
- web
- timestamp
- epoch
- brute-force
- burp-intruder
- clock-skew
- path-param
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1338
  verified_at: '2026-12-17T00:00:26+08:00'
  notes: 已对照原文与截图核对：/whatsthetime/1 梗图提示、本地 int(time.time()) 不中、Burp Intruder 以当前时间戳-100 逐秒递增爆破、命中长度 196 vs 514 返回 flag JSON 均与原文一致；PoC 命中判断已改为检测 JSON 响应；无比赛名/URL/作者/文章ID；原文未给受影响版本，affected_versions 为空正确
url: /docs/ctf/web/ctf-web-epoch-timestamp-path-param-clock-skew-intruder-bruteforce/
draft: false
kb_aliases:
- whatsthetime 时间戳
- epoch 时间戳爆破
- 服务器时钟偏差爆破
- timestamp 路径参数枚举
---

## 一句话结论

接口 `/whatsthetime/1` 返回 “WHEN YOU GET THE EPOCH TIME JUST RIGHT” 梗图提示，推测路径参数必须是当前 Unix 时间戳；用本地 `int(time.time())` 直接请求不中（本地与服务器时钟有偏差），改在 Burp Intruder 里以「当前时间戳 - 100」为起点、步长 1 递增爆破，未中响应 514 字节、命中返回 196 字节的 `{"flag": ...}` JSON。

## 原理

- Unix epoch 时间戳是 UTC 秒数的整数（与时区无关），服务端若以 `ts == int(time.time())` 或窄窗口校验，攻击者需提交与服务端当前时刻一致的秒数。
- 本地和服务器时钟存在几秒到几十秒偏差（NTP 不同步），直接用本地 `time.time()` 往往差若干秒导致校验失败。
- 秒级时间戳空间在该窗口内极小：从本地时间戳往前退 100 秒再逐秒 +1 覆盖偏差范围即可命中。
- 命中判定可用响应长度差异（原文未中 514、命中 196 且 body 为 flag JSON）。

## 触发条件

- 接口要求提交当前时间/时间戳（路径参数、查询参数或 Cookie）。
- 能通过提示/源码/报错推断校验的是秒级 epoch 时间戳。
- 服务端时钟与本地偏差在合理范围（通常 ±100 秒内）。

## 利用步骤

1. 访问 `/whatsthetime/1`，从提示文字确认参数是 epoch time（当前 Unix 时间戳，秒级）。
2. 写脚本用 `int(time.time())` 请求，确认不中。
3. Burp Intruder：位置放路径末尾数字；Payload type Numbers，From=`int(time.time())-100`，步长 1，To 覆盖 +100；发起攻击。
4. 按响应长度找长度不同的那一条，读取返回的 flag JSON。

## PoC

```python
import time, requests
base = 'http://target/whatsthetime/'
now = int(time.time())
for ts in range(now - 100, now + 100):
    r = requests.get(base + str(ts))
    if r.text.startswith('{"flag"'):   # 命中返回 {"flag": ...} JSON（Burp 中命中 196 vs 未中 514 字节）
        print(ts, r.text); break
```

## 变体与关联

- 变体：时间戳参数在 body/Cookie；配合 `||` 改成毫秒级或签到类接口。
- 关联：JWT/备份文件名的时间戳爆破卡（同类「时间戳空间小、可枚举」思路）。
- 边界：校验带随机 nonce/签名的不可爆破。

## 检测与防御

- 不要只用时间戳做唯一校验，改用服务器下发的 nonce/签名；对同一来源的连续近邻时间戳请求限速与告警。
- 检测：同一接口短时间内收到一串相邻整数路径的请求。
