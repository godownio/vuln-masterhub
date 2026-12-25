---
id: crypto-side-channel-profiler-exec-count-password-oracle
title: 性能剖析统计泄露作为逐字符口令预言机：按行执行次数爆破登录口令
type: scenario
domain: crypto
path: crypto/side-channel
technique: profiler-exec-count-password-oracle
tags:
- crypto
- side-channel
- profiler
- execution-count
- oracle
- password
- python
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1094
  verified_at: '2026-12-12T21:53:27+08:00'
  notes: 已对照原文与PoC核对：profiler timings元素(行号,执行次数,开销)、pro=False隐藏执行次数、长度早退len==2判据、逐字符hacker_pro[2][1]==i+2判据均与原文脚本一致；未复现
url: /docs/crypto/side-channel/crypto-side-channel-profiler-exec-count-password-oracle/
draft: false
kb_aliases:
- profiler 执行次数预言机
- 执行统计侧信道
- 调试统计泄露口令
- 逐字符口令预言机
- login profiler oracle
---

## 一句话结论

当交互式服务把 Python profiler 的 `get_stats().timings`（每行记录“行号、执行次数、累计耗时”）返回给客户端时，逐字符短路比较的口令校验会被变成逐字符预言机：正确前缀使比较循环多迭代一轮，对应行的执行次数随之 +1，攻击者无需高精度计时即可按计数增量逐位还原完整口令。

## 原理

- **执行计数是确定性信息**：`profiler.get_stats().timings` 的每个元素形如 `(代码行号, 执行次数, 累计开销)`。与 timing 侧信道不同，执行次数精确反映控制流执行了哪些分支、循环迭代了多少轮，不受网络抖动影响，信噪比极高。
- **长度检查的早退特征**：`login` 先比较输入长度，长度不符立即返回，此时只有固定少数几行被执行（原文脚本据此判断返回统计长度为 2 即为早退）；长度正确则进入后续逐字符循环，统计中出现更多行、更多执行次数。
- **逐字符比较泄露前缀**：循环 `for i in ...: if input[i] != password[i]: return False` 的执行轮数等于“输入与口令的最长匹配前缀 + 1”。固定已确认前缀、其余位置填占位符，遍历候选字符时，正确字符会让循环体多执行一轮，对应行的执行次数出现可区分的 +1。
- **为什么可远程利用**：普通逐字符 timing 攻击需要微秒级测量和大量采样；而暴露的执行计数是整数，单次查询即可判定，只要应用把统计结构原样返回（或在 `pro` 模式下返回计数），攻击就是确定性的。
- **成立前提**：统计在口令比较之后采集并返回，且返回结构中的行号/元素顺序可被客户端解析和索引（原文通过 `eval` 解析返回的 Python 字面量并检查固定下标元素的执行次数）。

## 触发条件

- 服务端在响应中返回 profiler/调试统计（行号、执行次数、耗时），且执行次数可见；若统计被关闭（原文提到 `pro=False` 时隐藏执行次数）或仅返回总耗时，则需退化为 timing 攻击。
- 口令校验为逐字符短路比较，循环轮数依赖与秘密的匹配前缀。
- 攻击者可重复调用登录接口并控制输入长度与内容；每个候选字符可独立探测。
- 返回统计中的行号/下标稳定，可定位到比较循环所在行。

## 利用步骤

1. 提交若干不同长度的输入，解析返回的统计结构，识别长度检查早退的特征（如统计仅含固定两条记录），逐步调整长度直到进入正常校验路径，确定口令长度。
2. 定位口令比较循环对应的统计元素（行号或数组下标）。
3. 固定已确认前缀、其余位置用占位符补足到正确长度，遍历候选字符集提交；比较返回的执行次数，正确的下一个字符会使循环行计数 +1。
4. 逐位迭代至完整口令，登录获取 flag 或相应权限。

## PoC

```python
import string
# query(candidate) 返回服务端 profiler timings 的可解析结构，元素形如 (行号, 执行次数, 耗时)
# 原文用 pwn remote 交互并通过 eval 解析返回行

def query(s: str):
    ...

# 1) 长度探测：早退时统计只有固定两条记录，长度正确后记录变多
n = 0
while True:
    prof = query("0" * n)
    if len(prof) != 2:
        break
    n += 1

# 2) 逐字符爆破：比较循环行的执行次数随“正确前缀”递增
known = ""
for i in range(n):
    for c in string.printable:
        prof = query((known + c).ljust(n, "0"))
        if prof[2][1] == i + 2:  # prof[2] 为比较循环行，[1] 为执行次数
            known += c
            break
print(known)
```

## 变体与关联

- 变体：暴露的调试信息换成 Flask/Django debug toolbar、cProfile 文本输出、ORM 查询计数、OpenTelemetry span 计数、GraphQL resolver 调用次数等，同样可作为“分支/迭代计数预言机”。
- 变体：仅暴露总耗时时退化为逐字符 timing 攻击（需要大量采样与统计判别）。
- 关联：[[crypto-side-channel-sage-is-prime-timing-oracle-crt]]（计时侧信道构造整除预言机并 CRT 恢复）。
- 边界：常数时间比较（`hmac.compare_digest`）、统计关闭或计数被隐藏/取整、校验非逐字符短路（如先哈希再比较）时该手法失效。

## 检测与防御

- 检测：生产响应中出现 profiler 行号/执行次数/耗时等内部统计；登录接口对相同输入返回可区分的内部分支信息；同一来源大量等长、单字符变化的登录尝试。
- 防御：不在生产环境返回调试/性能统计，关闭 debug toolbar 与 profiler 端点；口令比较使用常数时间函数（`hmac.compare_digest`）；登录失败统一响应、限速，并监控异常探测模式。
