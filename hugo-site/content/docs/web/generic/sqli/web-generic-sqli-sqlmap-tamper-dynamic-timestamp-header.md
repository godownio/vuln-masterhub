---
id: web-generic-sqli-sqlmap-tamper-dynamic-timestamp-header
title: 时间戳防重放接口的 SQL 注入：自定义 sqlmap tamper 用 time.time() 每请求重算毫秒 timestamp 头并写入 appId/appKey 等业务头
type: scenario
domain: web
path: web/generic/sqli
technique: sqlmap-tamper-dynamic-timestamp-header
tags:
- sqli
- sqlmap
- tamper
- timestamp
- replay
- http-header
- json-api
- bypass
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1438
  verified_at: '2026-12-20T19:34:56+08:00'
  notes: 已对照原文及 01.gif 核对：replacehead.py 的 tamper(payload, **kwargs) 写 kwargs['headers'] 静态业务头 + time.time() 毫秒 timestamp 与原文代码一致；截图见 Timestamp 1535359541797 于 TRAFFIC OUT 重算但随后连接超时重试，原文无注入成功/库名枚举实证，卡片已如实标 low 并在边界写明；原文拼好的 data 变量未使用、Sign 头未动态生成，卡片已指出。未运行 sqlmap
url: /docs/web/generic/sqli/web-generic-sqli-sqlmap-tamper-dynamic-timestamp-header/
draft: false
kb_aliases:
- sqlmap tamper 时间戳
- sqlmap 自定义 tamper 动态时间戳
- 绕过时间戳防重放
- replacehead tamper
- timestamp 头 SQL 注入
- sqlmap 自定义请求头
---

## 一句话结论

部分 JSON API 要求请求头带 13 位毫秒 `timestamp`（防 Burp 抓包重放）以及 appId/appKey/clientId 等业务头，时间戳过期或重放会被拒；写一个自定义 sqlmap tamper 插件，在 `tamper(payload, **kwargs)` 里向 `kwargs["headers"]` 写入这些静态头，并用 `time.time()` 每次重新计算 `timestamp = int(round(time.time()*1000))`，sqlmap 后续每个请求都会带新生成的时间戳，从而能继续对该接口参数做注入测试。

## 原理

- **时间戳防重放**：服务端要求请求头带当前毫秒时间戳；Burp 重放或 sqlmap 自动发请求时时间戳是旧的，会被拒。解法不是手工改一次，而是「每个请求前都重新生成」。
- **sqlmap tamper 机制**：tamper 目录下每个插件实现 `tamper(payload, **kwargs)`，`kwargs` 可拿到 `headers`/`body` 等；修改 `kwargs["headers"]` 字典即可为 sqlmap 发出的请求增改请求头。原文参考了自带的 `xforwardedfor.py`（`headers = kwargs.get("headers", {}); headers["X-Forwarded-For"] = randomIP(); return payload`）。
- **原文的 replacehead.py**：往 headers 写入 Connection: keep-alive、appId、appVersion、clientId、sequenceId、accessToken、language、timezone、appKey 等固定业务头；再用 `t = time.time(); timestamp = int(round(t * 1000))` 生成 13 位毫秒时间戳写入 `headers["timestamp"]`，`return payload` 让 sqlmap 继续注入。
- **调用方式**：`--data` 传原始 JSON（loginId 值处为注入点），`--tamper replacehead` 在每次请求前执行，`-v 5` 看流量，`--dbms mysql --dbs`。
- **原文截图证据**：sqlmap 的 TRAFFIC OUT 请求确实带上了本次运行重算的 Timestamp（`1535359541797`，对应 2018-08-27 16:45:41 CST，与运行时间吻合），说明 tamper 生效；但同屏出现 `[CRITICAL] connection timed out to the target URL or proxy. sqlmap is going to retry` 并重试，原文未给出注入点确认或库名枚举的最终输出（原文未给出完整利用实证，置信度 low）。
- **注意 Sign 头**：截图里的请求还带 `Sign: e1fa63f5e2f77f027a8b228e2e4c1470` 头，原文 tamper 代码未对它做任何动态生成；如果服务端签名覆盖 timestamp，仅刷新 timestamp 而签名不动仍会失败——原文未说明 Sign 的算法或是否校验。另外 tamper 里拼好的 `data` 变量只 `print` 未使用（注入点实际靠 sqlmap 的 `--data` 与 payload 占位完成）。

## 触发条件

- 目标接口要求毫秒级 `timestamp` 请求头做防重放（或同时要求 appId/appKey 等固定业务头），且未对 timestamp 做一次性消费、或签名不覆盖 timestamp。
- 攻击者已抓到一份合法请求，知道所需头字段与静态取值（appId、appKey、clientId 等）。
- sqlmap 可加载自定义 tamper（把 `replacehead.py` 放进 tamper 目录，`--tamper replacehead`）。
- 注入点可用 sqlmap 的 `--data`/`-r` 描述（原文用 JSON `--data`）。

## 利用步骤

1. 抓一个合法请求，记下 JSON body 与请求头（timestamp、appId、appKey、clientId、sequenceId、language、timezone 等）。
2. 在 sqlmap tamper 目录新建 `replacehead.py`：按 `tamper(payload, **kwargs)` 写入静态业务头，并在每次调用时重算 `headers["timestamp"]`。
3. 运行：`python sqlmap.py -u "<url>" --data '<带注入点的 JSON>' --tamper "replacehead" --dbms mysql -v 5 --dbs --proxy=http://127.0.0.1:8080`。
4. 用 `-v 5` 在 TRAFFIC OUT 里确认每次请求的 Timestamp 都是新生成的毫秒时间戳。
5. 若接口另有签名头（如 Sign）且签名覆盖 timestamp，需要在 tamper 中按其算法同步重算签名（原文未给出算法，属合理推断）。

## PoC

```python
# replacehead.py —— sqlmap tamper：每次请求刷新毫秒 timestamp 并补齐业务头
import time
from lib.core.enums import PRIORITY

__priority__ = PRIORITY.NORMAL

def dependencies():
    pass

def tamper(payload, **kwargs):
    headers = kwargs.get("headers", {})
    headers["Connection"] = "keep-alive"
    headers["appId"] = "MB-MJ-0000"
    headers["appVersion"] = "01.00.00.00000"
    headers["clientId"] = "8F5BD72F-EAC5-4A5F-9093-77328C81E1AE"
    headers["sequenceId"] = "20161020153428000015"
    headers["accessToken"] = ""
    headers["language"] = "zh-cn"
    headers["timezone"] = "+8"
    headers["appKey"] = "1fff7639ddc580d9cdfb16bde1d67249"
    headers["timestamp"] = str(int(round(time.time() * 1000)))   # 13 位毫秒，每次请求重算
    return payload
```

```text
python sqlmap.py -u "<target>/openapi/v2/user/login" \
  --data '{"loginId":"<inject point>","password":"..."}' \
  --tamper "replacehead" --dbms mysql -v 5 --dbs --proxy=http://127.0.0.1:8080
# 原文截图：TRAFFIC OUT 请求头 Timestamp: 1535359541797（本次运行重算）
```

## 变体与关联

- 变体：同一 tamper 思路适用于任何「每请求需新鲜值」的头（timestamp、nonce、自增 sequenceId）；也可在 tamper 中同时重算签名（若算法能从前端 JS 复刻）。
- 关联卡：[[web-generic-sqli-aes-cbc-encrypted-param-sqlmap-custom-tamper]]（自定义 tamper 做加解密后注入）、[[web-generic-sqli-dual-waf-strip-token-double-urlencode-tamper]] 与 [[web-generic-sqli-base64-encoded-param-tamper]]（tamper 绕过编码/WAF）、[[web-generic-auth-http-proxy-auto-resign-md5-sorted-key-api]]（代理自动重签给 sqlmap/Burp 流量用）。
- 边界：服务端若校验时间窗且与本地时钟偏差大需校准；签名覆盖 timestamp 时必须同步重算签名；**原文未给出该接口注入成功的最终证据**（截图止于 sqlmap 连接超时重试），使用前应先自行确认注入点存在。

## 检测与防御

- 检测：同一接口请求头 timestamp 每次递增本身正常，重点是工具指纹（sqlmap UA `sqlmap/1.x`、注入 payload 特征）与请求节奏；WAF 可识别 sqlmap 的 UA/默认特征。
- 防御：时间戳校验与参数签名绑定（sign 覆盖 timestamp + nonce + body 哈希），nonce 服务端一次性消费/缓存防重放，签名密钥仅放服务端；接口限频；对异常 UA 与高频请求告警。
