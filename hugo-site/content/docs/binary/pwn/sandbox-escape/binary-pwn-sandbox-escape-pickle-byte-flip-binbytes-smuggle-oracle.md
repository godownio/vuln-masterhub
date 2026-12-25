---
id: binary-pwn-sandbox-escape-pickle-byte-flip-binbytes-smuggle-oracle
title: Pickle 数据流单字节翻转改操作码：BINBYTES→SHORT_BINBYTES 重解析长度走私指令，把敏感数据夹带为元组元素并借业务包含判断逐字符泄露
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: pickle-single-byte-opcode-smuggle-data-smuggle-oracle
tags:
- python
- pickle
- deserialization
- opcode
- jail
- oracle
- information-disclosure
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1118
  verified_at: '2026-12-13T04:59:01+08:00'
  notes: 已对照原文全文与5张图片核对：源码eval(F(n).load())与name in players回显oracle、pickle协议4流结构、偏移11处B→C(0x42→0x43)长度重解析、MARK/C/B走私与TUPLE3（flag末尾}作EMPTY_DICT）均一致；修正原文254阈值为实测阈值（255及以下C，256起B，本地Python3.12验证）；同族卡long4-short-binunicode为不同载体与泄露通道；无比赛名与来源字段
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-pickle-byte-flip-binbytes-smuggle-oracle/
draft: false
kb_aliases:
- pickle 单字节 +1 改 opcode
- BINBYTES 改 SHORT_BINBYTES
- pickle 指令走私
- 受限 Unpickler 数据夹带
- find_class 被重写时的 pickle jail
---

## 一句话结论

当服务端把含敏感数据的元组 `(name, players, secret)` 序列化后只允许攻击者改写其中一个字节（如 +1），且反序列化用重写 `find_class`、禁用 `__builtins__` 的受限 Unpickler 时，把 name 字段的 `B`（BINBYTES, 0x42）翻成 `C`（SHORT_BINBYTES, 0x43），长度字段从 4 字节变 1 字节，后面本作为名字数据的字节就被当作 opcode 解析；用 `(` MARK + `C` 构造猜测前缀、用大长度 `B` 吞掉原 players 与 secret 数据使其成为第二个元素，secret 末尾自带的 `}`（EMPTY_DICT 操作码）充当第三元素完成 TUPLE3，最后借 `name in players` 的子串判断与回显逐字符爆破出敏感串。

## 原理

- **两种 bytes 操作码的长度格式不同**：pickle 协议 4 中 `B`（BINBYTES）后跟 4 字节小端长度，`C`（SHORT_BINBYTES）后跟 1 字节长度。把 `0x42` 加一变成 `0x43` 后，反序列化器只读 1 字节长度，原本长度字段剩下的 3 个字节和紧随其后的 name 内容全部进入 opcode 流——即“长度字段重解析”导致指令走私，name 从数据变成可执行的 pickle 程序。
- **走私段的构造**：在 name 里预埋 `\x94(` 之类的字节让解析保持合法；`(`（MARK）开启栈上标记，`C <len> <guess>` 压入攻击者猜测的字符串，`\x94`（MEMOIZE）便于后面引用；再用 `B <4 字节长度> <后续字节>` 让 BINBYTES 把“填充数据 + 原序列化流里剩余的 players 列表与 secret 字符串”整体读成一个 bytes 对象，于是元组第二元素从“名字列表”变成“包含 secret 的字节串”。
- **为什么 `name in players` 成了 oracle**：业务代码是 `if name in players: print(f"{name} joined ...")`。当 players 被夹带成“包含 secret 的 bytes”后，判断变成子串包含；name 为逐字符增长的猜测前缀，命中时响应回显该前缀，攻击者即可逐字符确认 secret。
- **第三个元组元素的来源**：`TUPLE3` 需要三个栈对象。secret 若为 `flag{...}` 形式，其最后一个字节 `}`（0x7d）正是 EMPTY_DICT 操作码，会在走私解析中被压入一个空字典充当第三元素；若目标 secret 没有这种自带的“操作码字符”，也可以自己补一个 `}` 字节。
- **为什么常规 RCE 链在这里不可用**：`find_class` 被重写为恒返回无害占位对象、`__builtins__` 置空，GLOBAL/REDUCE 类做法失效；该手法不加载任何类，只利用解析器的长度语义错位和业务判断回显。

## 触发条件

- 服务端 pickle 序列化一个包含用户可控字段与敏感数据的元组/结构，并把序列化结果交回同一进程反序列化。
- 存在“可控地修改序列化流中某一个字节”的原语（例如读取一个字节值作为下标、对该位置字节 +1 mod 0xFF）。
- 用户可控字段足够长（达到 256 字节及以上；CPython 对 255 字节及以下仍选 `C`），使序列化器选择 `B`（BINBYTES）而非 `C`；且可控内容能预埋合法操作码（字段本身允许任意字节或高自由度字符）。
- 反序列化后存在基于该数据的业务判断/回显，可作为 oracle。

## 利用步骤

1. 用 `pickletools.dis` 打印服务端返回/构造的序列化流，确认协议版本与 name 字段操作码：协议 4 的 `\x80\x04\x95` + 8 字节 frame 长度之后就是 name 的 `C`/`B`；name 达到 256 字节及以上时为 `B`（255 字节及以下仍为 `C`）。
2. 记录 `B` 的偏移（示例为 11），准备“名字”载荷只用于承载 opcode 序列，并在末尾填充使其长度固定、长度字段可知。
3. 设计走私序列：`\x94(` 起手 → `C <len(guess)> <guess>` → `\x94` → `B <4 字节长度> <padding>`，其中 B 的长度按本地复现出的 players 序列化长度动态计算，使 BINBYTES 恰好吞掉“原 players 数据 + secret 之前的部分”。
4. 发送载荷后把偏移处的字节加一（如发送字节值 `\x0b` 表示下标 11），使 `B`→`C`。
5. 观察响应是否回显 “joined”：命中即当前猜测前缀正确；逐字符循环猜解，按命中长度调整长度字段与 padding（注意猜测串长度为 10 时对应字节 `\n` 会在行输入处被截断，需要规避；同时 name 总长受输入上限约束）。
6. 为可重复性本地起同版本 Python 复现：用同样的 Pickler 生成 `(name, players, secret)`，手动改字节后 `Unpickler.load()` 验证构造。

## PoC

```python
# 关键载荷骨架（协议 4，name 长度 ≥256 才会用 B；偏移 11 处为 name 的 BINBYTES）
guess = b"flag{"          # 逐字符增长的猜测前缀
payload = b"\x94(C" + bytes([len(guess)]) + guess + b"\x94B" + length_le4 + padding
# length_le4: 使 BINBYTES 吞掉 players 序列化数据与 secret 前段的 4 字节长度，需按本地复现的 players 长度计算
send_name(payload)          # 服务端把 name 以 BINBYTES 写入序列化流
send_byte(11)               # 令下标 11 处字节 +1：0x42 'B' -> 0x43 'C'
# 响应含 "joined" 即猜中；逐字符迭代
```

## 变体与关联

- 可改的其他长度格式对：`X`（BINUNICODE，4 字节长度）→ `\x8c`（SHORT_BINUNICODE，1 字节长度）等同理，只要能把“长格式”翻成“短格式”即可制造重解析。
- 若没有 +1 原语而是任意单字节写，也可直接替换操作码；若可写多字节则可用其他 opcode 走私数据。
- 与既有卡 [[binary-pwn-sandbox-escape-pickle-byte-flip-long4-short-binunicode-leak]] 同属“单字节翻转操作码改变长度域”的原语：该卡用 `LONG4→SHORT_BINUNICODE` 把秘密并进整数直接回显；本卡用 `BINBYTES→SHORT_BINBYTES` 把 name 字段变成完整 opcode 流、重排元组后借业务包含判断做逐字符 oracle，载体与泄露通道不同。
- 与既有卡 [[web-python-deserialization-pickle-parser-differential-checks]]（不同 pickle 解析器对同一字节的语义差异）、[[web-python-deserialization-pickle-loads-reentry-binbytes-bypass]]（BINBYTES 携带 bytes 二次反序列化）同属“操作码/解析差异”类技巧，但本卡核心是单字节改写触发的长度重解析与数据夹带。
- 若目标回显的是异常/日志，可把 oracle 换成时间差或状态码差。

## 检测与防御

- 不要对用户可影响的字段与敏感数据一起 pickle；序列化流落地前用 HMAC/签名保护，反序列化前校验完整性，任何字节修改即拒绝。
- 受限 Unpickler（禁用 find_class/builtins）只能阻止类加载型 RCE，不能阻止本类“不加载类”的数据夹带与 oracle 泄露，必须从“不让攻击者修改序列化流”入手。
- 检测：反序列化流中出现 `B`/`C` 长度与实际不符、TUPLE3 前后栈结构异常、以及同一连接高频率重连并提交递增前缀的猜测行为。
- 业务侧对敏感值比较使用常量时间或直接不返回可区分的差异响应。
