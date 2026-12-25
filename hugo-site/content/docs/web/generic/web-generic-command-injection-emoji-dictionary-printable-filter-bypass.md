---
id: web-generic-command-injection-emoji-dictionary-printable-filter-bypass
title: 表情符号字典替换命令注入：输入被限制为“不含可打印 ASCII”，应用自己把 emoji 译成命令字符后 os.popen
type: scenario
domain: web
path: web/generic
technique: emoji-dictionary-substitution-command-injection
tags:
- web
- command-injection
- filter-bypass
- emoji
- dictionary-substitution
- python
- os-popen
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1133
  verified_at: '2026-12-13T08:13:14+08:00'
  notes: 已对照原文与图片核对；先检查printable再emoji字典替换后os.popen、cat星号泄源码与图片回显一致；原文字典有删减，PoC映射为示意；未本机执行
url: /docs/web/generic/web-generic-command-injection-emoji-dictionary-printable-filter-bypass/
draft: false
kb_aliases:
- emoji 命令注入
- 表情符号命令执行
- emoji 字典替换绕过
- 非可打印字符过滤绕过
- printable 黑名单绕过
---

## 一句话结论

当接口先检查“输入中不能出现任何可打印 ASCII 字符（空格除外）”、随后又把自定义 emoji→字符/单词 的映射表用于替换，并把替换结果拼进 os.popen 执行时，攻击者只发送表情符号即可通过检查；应用自己会把 emoji 翻译成 cat、flag、星号、分号等命令字符并执行，从而用表情拼出任意命令读取源码或 flag。

## 原理

- **检查对象与执行对象不一致**：过滤针对原始输入（只识别 string.printable 里的 ASCII），执行用的是经过字典翻译后的字符串；两套表示之间隔了一层应用自己的“解码”，检查看得见 emoji 却看不懂它会变成什么。
- **非可打印字符通过检查**：emoji 不属于 ASCII printable 集合，`set(user_input) & set(string.printable.replace(' ', ''))` 为空，检查放行。
- **字典翻译后进入 shell**：替换循环把命中的 emoji 键替换为对应字符或单词（如 🐱→cat、🏳→flag、⭐→*、🚩→;），再执行 `os.popen(command + " 2>&1")`；替换结果包含空格与命令语法，而输入检查已经通过，形成命令注入。
- **为什么成立**：过滤规则的设计假设是“用户输入什么就执行什么”，但应用在中间做了符号翻译；任何“先校验、后翻译、再执行”的管线都等价于绕过了校验。
- **原文演示**：用 emoji 拼出 `cat *` 一类命令，提交后回显源码内容（并连 emoji_table 一起泄漏），证明非可打印输入可以翻译成完整命令。

## 触发条件

- 应用对输入做字符集校验（如禁止 printable ASCII），并认为这样就自动防住了命令注入。
- 应用还存在符号→文本的字典翻译（emoji/表情、缩写、颜文字等），且翻译结果被拼进 shell（os.popen、os.system、subprocess shell=True）。
- 攻击者能获得字典内容（页面提示、源码泄漏、报错回显），或能猜出常见映射。
- 字典覆盖足够的字符/单词（命令与参数可拼出）。

## 利用步骤

1. 探测过滤规则：输入字母/标点被拒绝，输入 emoji/其他非可打印字符被接受。
2. 获取 emoji 字典（从页面展示、源码泄漏或输出回显中提取 emoji→字符/单词 的映射）。
3. 反向使用字典，把目标命令（如 `cat *`、`ls`、`cd flag; cat *`）逐字符/逐词翻译成 emoji 串。
4. 提交 emoji 串；服务端替换后执行命令，读取回显中的源码/flag。
5. 字典覆盖不足时优先用短命令与已有单词键组合，或先拼 `cat *` 泄源码再扩展利用。

## PoC

```python
# 目标侧示意（与原文逻辑同构）:
# if set(user_input) & set(string.printable.replace(' ', '')): return   # 含可打印字符则拒绝
# for emoji, text in emoji_table.items():
#     if emoji in command:
#         command = command.replace(emoji, text).lower()
#         os.popen(command + " 2>&1")
#
# 攻击侧: 用逆向字典拼命令（示例，映射仅为示意）
reverse = {'🐱': 'cat', '⭐': '*'}
payload = reverse['🐱'] and '🐱⭐'      # 替换后 -> "cat *"
# 提交 payload：不含任何可打印 ASCII，但翻译后进入 os.popen
```

（片段为原理示意，未在本机执行。）

## 变体与关联

- [[web-generic-command-injection-amp-decimal-ip-wget-reverse-shell]]：同为命令注入字符过滤绕过，但用 & 拼接、十进制 IP，不依赖应用自身的字典翻译。
- [[ai-security-jailbreak-emoji-stuffing-chaining-filter-bypass]]：emoji 用于 LLM 输入过滤绕过，机制不同（语义拆词），但“emoji 绕过字符过滤器”的思路同源。
- 其他“校验与 sink 分离”类绕过可类比：校验只看原始输入、执行用解码/翻译后的内容时，任何应用自带的解码逻辑都可能成为绕过通道。

## 检测与防御

- **根本修复**：不要把用户可控字符串拼进 shell；改用参数化 subprocess 列表（shell=False）+ 命令/参数白名单。
- **校验位置**：如必须执行，应在最终执行字符串上校验，而不是在一个与执行表示脱节的中间形态上校验。
- **架构隔离**：字典翻译与命令执行分离，翻译结果不得进入命令解释器；需要执行时用受限 DSL 映射到固定命令。
- **监控与加固**：审计 os.popen/os.system 调用点，监控命令中出现 `*`、`;`、flag 等异常模式；容器最小权限、只读文件系统降低影响。
