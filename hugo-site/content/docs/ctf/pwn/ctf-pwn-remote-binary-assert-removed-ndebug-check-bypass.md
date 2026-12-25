---
id: ctf-pwn-remote-binary-assert-removed-ndebug-check-bypass
title: 源码 assert 在远端二进制被编译去掉（NDEBUG）：用错误长度写探测是否 abort，依赖断言的校验不构成边界
type: scenario
domain: ctf
path: ctf/pwn
technique: release-binary-assert-removed-probe-bypass
tags:
- ctf
- pwn
- assert
- ndebug
- release-build
- validation-bypass
- source-binary-diff
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1423
  verified_at: '2026-12-20T12:46:41+08:00'
  notes: 已对照原文全文核对（该题原文仅文字+PoC，3 张图不涉及）：源码 assert 在远端 binary 被去掉、write 长度不对不 abort 的发现方式，以及 PoC 序列（16 次 _open("..","lyrics") 反复读、12 首 The Beatles/Girl、fd 共 31（含 stdin/stdout/stderr）、_open("..","flag")、读 31 次后 _read(12)/_read(0)，利用读时栈不初始化带出数据）均与原文一致；NDEBUG/Release 解释为通用背景，卡内以假设语气表述。未验证点：未复跑题目；原文未贴源码/未明说 fd 与栈操作如何受 assert 影响，卡内已如实标注原文仅给 PoC 与两句说明。dedup 候选均 new/related 非同链。
url: /docs/ctf/pwn/ctf-pwn-remote-binary-assert-removed-ndebug-check-bypass/
draft: false
kb_aliases:
- assert 被去掉
- NDEBUG 断言失效
- 远端 binary 无 assert
- 长度不对不 abort
- assert 校验绕过
- release 构建 断言消失
---

## 一句话结论

C/C++ 源码里的 `assert(expr)` 在定义 `NDEBUG`（Release 构建）时被编译成空语句；如果题目/目标只在 assert 里做长度或状态校验，远端二进制里这个检查根本不存在——在 `write` 操作故意传入与长度字段不符的数据，正常应 abort 却"没有 abort"，即可确认断言被去掉，从而按"无此检查"的路径构造利用（本案据此再借 fd 数量与未初始化栈读取拿到 flag）。

## 原理

- `<assert.h>` 中 `assert(expr)` 在未定义 `NDEBUG` 时展开为"条件不成立则 `__assert_fail` 中止"；定义 `NDEBUG` 后展开为 `((void)0)`，不产生任何代码。
- 本地按源码直编（无 NDEBUG）时断言生效——非法输入会 abort；远端若用 Release/NDEBUG 构建，同一输入不再 abort，源码与二进制行为不一致，就是可利用的差异点。
- 探测方法（文章）：在 `write` 里输入错误长度，程序不 abort 即说明 assert 被去掉；随后可以执行"源码里会被 assert 拦住"的写入。
- 本案完整利用（文章仅给 PoC 与两句说明，未贴源码逻辑）：打开 16 个 ./data/../lyrics 并反复读、再开 12 首歌，使 fd 数达到 31（含 stdin/stdout/stderr），再打开 ./data/../flag 绕过第一处检查；读取时利用栈不初始化，先把一首歌读完、再读 flag、再读那首歌，把栈上残留的 flag 带出来。

## 触发条件

- 有题目/目标源码（含承担安全校验的 assert）与对应远端二进制可交互。
- 远端以 NDEBUG/Release 构建（去掉 assert）。
- 断言承担了长度/边界/状态检查，而不是纯调试断言。

## 利用步骤

1. 读源码，列出承担限制的 assert（如 write 的长度断言）。
2. 本地编译运行确认该断言会 abort；对远端提交同样非法输入，观察是否 abort / 断开。
3. 若远端不 abort → 断言已被去掉，按无该检查构造利用。
4. 本案后续（原文 PoC 序列）：凑 fd 到 31 后打开 ./data/../flag，并利用读取时栈不初始化带出 flag。

## PoC

```text
# 断言探测（原文描述）：
write(ID, length=错误值, ...)  -> 远端不 abort => assert 被去掉
```

```python
# 文章 PoC 主干（assert 去掉后的利用序列）
for i in range(16):
    _open("..", "lyrics")        # 打开 16 个 ./data/../lyrics
for i in range(16):
    for j in range(24):
        _read(0)
for i in range(12):
    _open("The Beatles", "Girl") # 再开 12 首 -> fd 共 31（含 stdin/stdout/stderr）
_open("..", "flag")              # 打开 ./data/../flag，绕过第一个检查
for i in range(31):
    _read(0)
_read(12)                        # 读 flag
_read(0)                         # 再读歌，带出栈上残留
```

## 变体与关联

- 变体：`#ifdef DEBUG` 才有的校验、仅在调试符号存在时走的路径、`assert` 后被优化掉的副作用（如 `assert(f())` 里的调用在 NDEBUG 下不执行）。
- 关联：与"源码与二进制行为不一致"相关的分析方法（对拍本地源码编译与远端行为）同族；未找到直接同一 sink 的既有卡。
- 边界：远端保留断言或把它换成了运行时返回错误时不成立；必须先做对比实验确认，不能只凭源码假设。

## 检测与防御

- 出题/开发：不要把安全校验写在 assert 里，改用运行时检查并返回错误；发布构建不要把校验逻辑放在仅断言路径。
- 检测/审计：检查构建是否定义 NDEBUG、断言是否被用作安全检查；逆向时先验证源码断言在远端是否存在。
- 响应：按真实二进制行为审计边界，重新评估所有依赖断言的校验。
