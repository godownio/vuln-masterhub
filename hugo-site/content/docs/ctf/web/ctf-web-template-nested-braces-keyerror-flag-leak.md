---
id: ctf-web-template-nested-braces-keyerror-flag-leak
title: 模板变量输出被过滤：嵌套花括号 {{{{flag}}}} 让 flag 落入再次解析的键名并经 KeyError 回显
type: scenario
domain: ctf
path: ctf/web
technique: nested-brace-template-keyerror-leak
tags:
- ctf
- web
- template
- jinja2
- output-filter
- keyerror
- information-leak
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1123
  verified_at: '2026-12-13T06:20:49+08:00'
  notes: 已对照原文全文与23张图核对：{{flag}}返回No flag for you、字面量flag正常显示证明过滤在输出层、缺失键回显Key X not found、嵌套花括号使flag落入再次解析的键名并经KeyError回显，与图文一致；confidence medium合理(原文未给渲染器实现)；卡内未落原始flag与比赛名；未在本机执行PoC
url: /docs/ctf/web/ctf-web-template-nested-braces-keyerror-flag-leak/
draft: false
kb_aliases:
- 双层花括号泄露模板变量
- Key not found 回显 flag
- 模板变量二次解析
- 输出过滤绕过
- templater 泄露
---

## 一句话结论

当模板功能允许用户自定义模板/变量、上下文里存在 `flag` 变量，且响应会把"裸 flag 值"过滤成伪装文案、但会把缺失变量报成 `Key <名字> not found!` 时，提交 `{{{{flag}}}}` 可以让内层 `{{flag}}` 先被替换成真实 flag，外层花括号使结果 `{{</*flag值*/>}}` 再被当作变量引用解析；缺失键错误把 flag 原样写进错误消息，绕过了对直接输出的过滤。

## 原理

- **应用行为（原文实测）**：模板页面支持 `{{变量}}` 变量替换和自定义键值对；直接提交 `{{flag}}` 时页面返回 `No flag for you!`，而直接在模板里写字面量 `flag` 会原样显示 `flag`——说明过滤发生在"变量替换后的输出"这一层，而不是把模板文本里的 `flag` 字样删掉。
- **缺失变量会报键名**：提交不存在的变量（如 `{{lipsum}}`）时页面提示 `Key lipsum not found!`，即变量解析器把未命中的键名原样拼进错误消息。
- **嵌套花括号的作用**：`{{{{flag}}}}` 中内层 `{{flag}}` 先被变量替换为真实 flag，剩下外层花括号包住替换结果，得到形如 `{{</*flag值*/>}}` 的文本；该结果如果再次经过变量解析（同一渲染器再解析一次，或页面本身作为模板渲染），解析器会把 `<flag值>` 当作变量名去查找，必然缺失，于是错误消息变成 `Key <flag值> not found!`——flag 以"键名"的形式出现在未经过滤的错误消息里。
- **为什么能绕过过滤**：输出过滤只把响应中出现的"裸 flag 字符串"替换为伪装文案；嵌套结构让 flag 第一次出现时被 `{{ }}` 包裹，过滤规则按整串/特定上下文匹配时不命中，而错误消息又走了另一条未过滤的拼接路径（异常信息），于是泄露。
- **为什么先测"输入过滤还是输出过滤"**：`{{flag}}` 被替换成伪装文案但字面量 `flag` 正常显示，说明过滤不是删除输入中的关键字；这一步决定了能否用"让敏感值出现在别的语法位置"的方式绕过。

## 触发条件

- 存在允许用户提交模板内容或模板变量的功能，模板中的 `{{名字}}` 会做变量替换，且替换结果还可能被再次解析/渲染。
- 模板上下文里包含敏感变量（如 `flag`），直接引用时输出会被过滤成伪装文案。
- 变量缺失时错误消息会回显请求的键名（`Key X not found!`），且该错误消息不经过输出过滤。
- 用户提交的模板被原样作为下一次渲染的输入（二次解析）。

## 利用步骤

1. 确认模板语法的变量引用方式（`{{name}}`），提交 `{{flag}}` 观察是否返回伪装文案（如 `No flag for you!`）。
2. 在模板里直接写 `flag` 字面量，确认输出层是否只过滤变量替换结果——若字面量正常显示，说明过滤在输出阶段而非输入阶段。
3. 提交不存在的变量确认错误格式（如 `Key lipsum not found!`），判断缺失键名会被回显。
4. 提交 `{{{{flag}}}}`：内层变量先展开，外层花括号在二次解析时把 flag 值当成键名查找，读取错误消息中的 `Key <flag值> not found!` 获取 flag。
5. 若一次嵌套不生效，可按应用的真实解析顺序调整层数（三层花括号、混用 `{% raw %}` 等）或换成把敏感值放入其它会被报错的语法位置（过滤器的参数、键名等）。

## PoC

```text
{{flag}}        -> No flag for you!        （直接引用被输出过滤）
flag            -> flag                    （字面量不受影响，确认过滤在输出层）
{{lipsum}}      -> Key lipsum not found!   （缺失变量回显键名）
{{{{flag}}}}    -> Key <flag值> not found! （flag 被当作第二次解析的键名回显）
```

## 变体与关联

- 变体：把敏感值插入到其它会回显输入的语法位置——过滤器参数（`{{x|default('<payload>')}}` 报错回显）、字典下标、include 的文件名、键值对的 key 等。
- 变体：输出过滤只替换一次时，可用编码/拆分/重复拼接让敏感值在响应中出现而过滤规则不命中；本卡利用的是"错误消息通道"绕过过滤。
- 关联：[[web-python-ssti-jinja-print-attr-tilde-list-output-evasion]]（Jinja2 输入黑名单 + 输出子串检测的双重绕过）、[[ctf-web-python-ast-parse-kwargs-filename-traceback-leak]]（利用异常/回溯回显敏感信息的同族思路）。
- 边界：错误消息被统一泛化（不返回键名）、模板只做一次替换且替换结果不再解析、或上下文不提供 `flag` 变量时，该方式不成立；原文未给出渲染器的具体实现，嵌套生效的确切解析路径属根据输入输出行为推断（confidence: medium）。

## 检测与防御

- 错误消息统一返回通用文案，不要回显用户输入的键名/表达式；模板解析异常只在服务端日志记录。
- 不要在模板上下文中直接注入 flag 等敏感变量；敏感值在输出前由后端判定，而不是靠响应内容替换。
- 模板只解析一次，用户输入不得再次作为模板输入（禁止二次渲染）；对 `{{{{`、嵌套分隔符、异常触发类输入做拦截与告警。
- 输出过滤要覆盖异常消息、响应头等所有回显通道，而不是只替换正常渲染结果的文本。
