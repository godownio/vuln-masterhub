---
id: ctf-web-time-t-int32-truncation-future-date-bypass
title: 未来日期校验用 64 位 time_t、下游截断为 int32：超大年份时间戳回绕到目标日期（2038 问题）
type: scenario
domain: ctf
path: ctf/web
technique: time-t-int32-truncation-validation-bypass
tags:
- ctf
- web
- time-t
- int32
- truncation
- y2038
- date-validation
- integer-overflow
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:28:46+08:00'
  notes: 已对照原文与图 09/10 核对：validate_future_date 用 64 位 time_t 与 now 比较，submit_registration 声明 int32_t 导致截断；3114-1-14→36102240000→int32 1742501632→2025-03-20、3114-1-15→1742588032→2025-03-21 与图中输出逐值一致，flag 与原文一致；与有符号回绕/时间种子类卡不同机制，独立成立。未连接原题服务器复现。
url: /docs/ctf/web/ctf-web-time-t-int32-truncation-future-date-bypass/
draft: false
kb_aliases:
- time_t 截断绕过
- int32 时间戳回绕
- 2038 问题绕过日期校验
- mktime 溢出
- 未来日期校验绕过
---

## 一句话结论

程序用 `validate_future_date()` 里的 64 位 `time_t`（`mktime` 返回值）判断"日期必须在未来"，随后却把同一日期的时间戳传给声明为 `int32_t` 的外部函数 `submit_registration(int32_t timestamp)`；在 64 位 Linux 上 `time_t` 是 64 位，跨过这个函数边界时被截断为低 32 位（有符号回绕），于是一个远在 3114 年的输入日期能通过"未来"校验，而落库时间戳等价于 2025-03 的某个日期，从而注册到目标日期拿到 flag。

## 原理

- `mktime(struct tm *)` 返回 `time_t`；现代 64 位 Linux 上 `time_t` 为 8 字节，可表示远超 2038 的年份。`validate_future_date` 用 64 位值与当前时间比较，输入 `3114-01-15`（`tm_year=1214`）能算出 `36102326400`，大于 now，校验通过。
- 但下游接口声明为 `extern void submit_registration(int32_t timestamp)`：64 位值传入时被截断为低 32 位 `1742588032`，有符号解释下约等于 `2025-03-21`。校验和实际使用看到的是同一日期在两个不同位宽下的两个值。
- 输入年份由 `scanf("%d-%d-%d", ...)` 解析为 int 后 `tm_year -= 1900`，没有年份上限；`mktime` 会对超范围字段做规范化（月份/日期滚动），进一步扩大了可构造空间。
- 攻击者要做的只是解一个同余问题：找一个日期 D，使 `time64(D) > now` 且 `(time64(D) mod 2^32)`（按 int32 解释）等于后端期望的时间戳（本案约 2025-03-20/21）。年份取 3114 附近时，`time64` 的高位恰好使低 32 位回绕到目标日期。
- **为什么成立**：日期校验与日期使用发生在不同精度上。只要校验用宽类型、落库/接口用窄类型，就存在"校验时合法、使用时是另一个日期"的经典截断对偶；2038 问题只是它在时间戳上的一个实例。

## 触发条件

- C/C++ 服务端接收用户可控日期（年份上界不严格）。
- 未来日期校验使用 `time_t`（64 位）或 `long long`，而落库/下游接口/序列化字段是 `int32_t`/32 位时间戳。
- 后端按截断后的时间戳执行敏感操作（注册、预约、令牌时效）。
- 攻击者可反复提交并观察结果。

## 利用步骤

1. 读代码/反编译确认类型差异：校验侧 `time_t`、提交侧 `int32_t`（或协议字段 4 字节）。
2. 用脚本枚举候选年份/日期，计算 64 位时间戳与 `ctypes.c_int32(t).value`，筛选"64 位在未来、32 位回绕到目标日期"的日期。
3. 通过服务提交该日期（本案为 TLS 上的交互式程序，用 `openssl s_client` 发送选项与日期）。
4. 观察返回；调整日期使 32 位值命中后端校验的目标日期（本案 3114-01-14/15 对应 2025-03-20/21）。
5. 成功后获得 flag/越权注册结果。

## PoC

```python
import ctypes, datetime

def ts64(date_str):
    dt = datetime.datetime.strptime(date_str, "%Y-%m-%d")
    return int((dt - datetime.datetime(1970, 1, 1)).total_seconds())

for d in ["3114-01-14", "3114-01-15"]:
    t64 = ts64(d)
    t32 = ctypes.c_int32(t64).value
    print(d, "t64=", t64, "int32=", t32,
          "=>", (datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=t32)).strftime("%Y-%m-%d"))
# 3114-01-14 t64=36102240000 int32=1742501632 => 2025-03-20
# 3114-01-15 t64=36102326400 int32=1742588032 => 2025-03-21
```

```bash
# 交互式服务：选项 1（提交注册）+ 目标日期
{ printf "1\n3114-1-14\n"; } | openssl s_client -connect target.example:443 \
  -servername target.example -quiet
# 返回 flag{7urn_y0ur_c0mpu73r_0ff_83f0r3_m1dn19h7}
```

## 变体与关联

- 同构问题：JWT `exp`/`iat` 用 int32 或无符号 32 位、数据库 timestamp 字段 32 位、文件 mtime/网络协议 32 位时间字段，都可能出现"校验/签名用宽值、消费用窄值"的分叉。
- 时间语义变体：`tm_year` 未减 1900、月份 0/12 的规范化、时区/DST 让 `mktime` 结果再偏移一天，可微调命中目标。
- 关联：弱随机/时间种子类 CTF 题 [[ctf-web-random-int-time-seeded-range-collapse]] 同样利用实现细节而非业务逻辑；时间戳精度/时区问题在 [[ctf-misc-idl-time-correction-pcap-sha256-ctr-keymat]] 中也有出现（不同场景）。
- 局限：需目标为 64 位 `time_t` 环境（32 位环境本身就是 32 位，无差异）；年份过大可能被 `mktime` 返回 -1 或未定义，需实测。

## 检测与防御

- 检测：提交的年份远超合理范围（如 > 2100）；同一请求的"校验时间"与"落库时间"相差数十年；时间戳字段出现负值/回绕值。
- 防御：全链路统一 64 位时间类型（`int64_t`/`time_t` 显式保持），落库字段与协议字段都升为 64 位；校验与使用使用同一个规范化后的值；对年份/日期设置合理上下界并在转换后再校验一次；针对 2038 边界做单元测试。
