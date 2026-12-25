---
id: ctf-misc-line-interpreter-crowd-input-return-label-injection
title: 行式歌词解释器的输入注入：CROWD 输入写回指令行后经 split(';') 二次解析，注入 RETURN 0 跳回隐藏段落取 flag
type: scenario
domain: ctf
path: ctf/misc
technique: line-interpreter-input-semantic-injection-return-label
tags:
- ctf
- misc
- python
- source-review
- interpreter
- injection
- ctf-misc
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1046
  verified_at: '2026-12-10T16:44:33+08:00'
  notes: 已对照原文Flag Hunters节核对：song_lines按lip逐行执行、CROWD输入写回song_lines后再次split分号解析、注入RETURN 0跳回第0行secret_intro打印flag与原文运行输出一致；未复跑
url: /docs/ctf/misc/ctf-misc-line-interpreter-crowd-input-return-label-injection/
draft: false
kb_aliases:
- 歌词解释器注入
- RETURN 标签跳转
- split 分号指令注入
- 用户输入写回脚本二次解析
- 隐藏段落 flag
---

## 一句话结论

Python 行式「歌词解释器」把用户输入（CROWD 行）直接写回指令数组并在后续重复执行到该行时再次 `split(';')` 解析；在输入中放入 `;RETURN 0;` 即可注入一条跳转指令，把执行流跳回第 0 行的隐藏段落（secret_intro，包含程序从不主动打印的 flag），从而读取敏感内容。

## 原理

- **解释器结构**：程序把整段文本 `splitlines()` 存入 `song_lines`，按 `lip` 逐行执行；每行先 `song_lines[lip].split(';')` 再逐 token 判断：`REFRAIN` 把 `RETURN <lip+1>` 写到 refrain 结束行并跳到 refrain 段，`RETURN n` 直接设置 `lip=n`，`CROWD` 则读取用户输入并写回 `song_lines[lip] = 'Crowd: ' + crowd` 后 `lip += 1`。
- **隐藏段落的未被达状态**：flag 位于第 0 行开始的 secret_intro；正常流程从 `[VERSE1]` 开始，每次 REFRAIN 通过写回的 `RETURN lip+1` 回到调用点之后，从不会执行第 0 行。
- **输入被当作代码再次执行**：CROWD 段每次 REFRAIN 都会重新执行，用户提交的内容已经被持久化进 `song_lines[lip]`。第一次执行时该行只走 CROWD 分支；下一次执行同一行时，`split(';')` 会把它切成多个 token，`Crowd: ` 被当作普通文本打印，而攻击者塞入的 `RETURN 0` 恰好匹配 `re.match(r"RETURN [0-9]+", line)`，把 `lip` 置 0，开始打印隐藏 intro。
- **为什么用分号**：解释器用 `;` 作为一行内的指令分隔符，且 CROWD 分支只在整段以 `CROWD` 开头时触发（输入被拼在 `Crowd: ` 之后）；用 `;` 把恶意指令从同一行中「切」出来，即可绕过「输入只是内容」的假设。
- **为什么成立**：用户数据与可执行指令共用同一存储与解析器，且输入没有经过转义；解释器没有对 CROWD 内容做纯文本化处理（只是字符串拼接），因此任何被支持的指令（本例 RETURN）都可注入。隐藏数据仅靠「不可达」保护，一旦控制流被改变即暴露。

## 触发条件

- 行式解释器的用户输入被写回指令数组，并在后续迭代中重新解析执行（原题 CROWD 段在每次 REFRAIN 都会执行）。
- 分隔符（`;`）可出现在用户输入中且未转义；存在可改变执行位置/状态的指令（如 `RETURN n`）。
- 目标位置存放敏感数据（隐藏段落/flag），且常规流程不可达。
- 输入长度/字符集没有禁止分号与指令关键字。

## 利用步骤

1. 通读解释器源码，确认 CROWD 输入被拼进 `song_lines[lip]`，并确认该行后续会被重复执行。
2. 找到分隔与指令匹配规则（`split(';')`、`re.match(r"RETURN [0-9]+", ...)`），构造输入 `;RETURN 0;`。
3. 在 CROWD 提示处提交该输入；继续让流程再次进入 REFRAIN，使注入行第二次被解析。
4. 注入的 `RETURN 0` 生效，解释器跳到第 0 行并逐行打印隐藏 intro，flag 随输出泄漏。

## PoC

```text
Crowd: ;RETURN 0;
```

提交后，第二次执行该行时等价于依次执行：

```text
Crowd:            ← 普通文本，打印
RETURN 0          ← 注入指令，lip = 0
```

随后解释器从第 0 行开始输出隐藏段落，其中包含 flag（原文运行输出中隐藏 intro 的 flag 即在此暴露）。

## 变体与关联

- 同模式的其它载体：用户输入被拼进被再次交给 shell/模板/正则解释器的字符串（二次解析注入）；把输入写入配置文件、脚本文件后被重新加载执行。
- 变体：若不允许分号，可尝试其它分隔/注释符；若没有 `RETURN`，可寻找其它能改变状态的指令（如跳转、结束、变量赋值）。
- 关联：行式解释器类技能的其它 CTF 卡见 [[ctf-pwn-interpreter-serialization-expansion-heap-overflow]]；通用注入思路与 [[web/generic/sqli]] 等「数据被当代码」类问题同源。
- 边界：输入被转义/只作为纯文本渲染、CROWD 行不会被再次执行、或隐藏数据不在可跳转的行内时，本手法不成立。

## 检测与防御

- 修复：用户输入与可执行指令存储分离，CROWD 内容只作为纯文本输出，不允许写回 `song_lines`；必须写回时转义分隔符并限制字符集/长度。
- 设计：解释器的指令集与用户数据使用不同的通道或类型，禁止「拼接后再次解析」；敏感内容不应依赖「不可达段落」隐藏，应有真正的访问控制。
- 检测：解释器输入中出现当前语言的分隔符与指令关键字（`;`、`RETURN n`、跳转类指令）且随后执行位置异常跳转；对隐藏状态的访问引发的输出可审计。
