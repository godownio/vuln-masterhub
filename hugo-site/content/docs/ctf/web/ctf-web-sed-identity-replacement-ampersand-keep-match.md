---
id: ctf-web-sed-identity-replacement-ampersand-keep-match
title: sed 替换内容被用户控制时用 &（GNU sed 亦可用 \0）做恒等替换：强制替换变成无操作，保留并回显被匹配的敏感内容
type: scenario
domain: ctf
path: ctf/web
technique: sed-identity-replacement-keep-matched-secret
tags:
- sed
- linux
- regex
- replacement
- identity
- information-disclosure
- redaction-bypass
- web
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1087
  verified_at: '2026-12-12T19:19:07+08:00'
  notes: 已对照原文全文与7张图核对；File Replacer 组件 sed s/{.*}/替换文本/g 拼接、图02替换演示、图03/04注入失败（bad option/文件路径整体检查）、图05本地终端理论注入、图06 反斜杠0与图07 & 恒等替换回显/proc/self/environ敏感值均与卡内一致；卡片用XXXX{secret}规避比赛名，标题别名正文均无比赛名；命令注入章节未打通，skipped理由成立；GNU sed \0与POSIX &平台差异已注明；无泄漏字段
url: /docs/ctf/web/ctf-web-sed-identity-replacement-ampersand-keep-match/
draft: false
kb_aliases:
- sed & 恒等替换
- sed \0 无操作替换
- 替换内容不改变原文
- redaction bypass sed
- 保留被替换内容
- sed 引用整个匹配
---

## 一句话结论

当 Web 工具把用户提供的“替换文本”放进 `sed 's/{.*}/<用户输入>/g' <文件>` 并对内容做强制替换时，若目标是读取本身含有 `{...}` 的敏感内容（如 `/proc/self/environ` 里的 flag），直接在替换文本中写 `&`（POSIX 语义：引用整个匹配）或 GNU sed 的 `\0`，替换结果就等于原匹配本身——sed 照常执行但内容原样保留，被替换逻辑掩盖的敏感值随之完整回显。

## 原理

- **工具结构**：页面把两个输入拼成命令执行——`sed 's/{.*}/<pattern 输入>/g' <file 输入>`（案例中用一条 `s/{.*}/truncated` 演示把 `{nothing}` 替换成 `truncated`；后端返回 stdout/stderr 与退出码）。
- **问题**：目标文件的敏感值本身包含花括号（如 `FLAG=XXXX{secret}`、`/proc/self/environ` 里的环境变量）。任何会命中 `{.*}` 的替换都会把花括号内的秘密改写成用户给的文本，输出里就看不到原始值。
- **恒等替换**：sed 替换文本中的 `&` 会被替换成“整个匹配到的文本”（POSIX 标准语义）；GNU sed 的 `\0` 同样指向整个匹配。把替换文本写成 `&`（或 `\0`），`s/{.*}/\0/g` 等价于“把匹配替换成它自己”，输出与原文件一致，flag 完整保留。
- **为什么可绕过“必须替换”的限制**：应用侧可能要求替换表达式必须匹配目标格式（否则直接不执行/判错）；`&`/`\0` 满足“有替换动作、格式合法”，但语义上是空操作，从而在不破坏目标内容的前提下读取它。
- **平台差异**：`&` 是 POSIX 保证的；`\0` 属 GNU sed 扩展，BSD/macOS/BusyBox sed 上不保证等价（可能报错或写入字面量 0）。案例目标为 GNU sed，两种写法均实测回显了 `/proc/self/environ` 中的 flag。
- **同类场景**：日志脱敏/替换工具、配置生成器、模板渲染中间层，只要“替换文本”由请求控制而匹配内容是需要保护的秘密，都可以尝试恒等替换让脱敏失效。

## 触发条件

- Web 应用把用户输入作为 sed 的替换文本（或整个 s 表达式的一部分）并对服务端文件执行替换，响应回显 sed 输出。
- 目标文件里的敏感内容会被该匹配规则命中（本例 `{.*}` 命中 flag 的花括号部分）；不命中则替换本身无影响。
- 应用不禁止 `&`、`\0`（通常不在关键词/字符黑名单中）；若输入再做转义，需确认 `&` 未被转义成 `\&`。
- 读取的文件在进程权限内可读（案例 `/proc/self/environ`）。

## 利用步骤

1. 观察页面/请求确认命令拼接形态：替换文本与文件路径分别作为参数提交（案例 POST 字段 `pattern`、`file`，前端拼接 `sed '...' <file>`）。
2. 先用正常内容验证替换行为（如示例文件里的 `{nothing}` → 输入值），确认 `{.*}` 会命中目标文件中的秘密。
3. 把替换文本改为 `&`（或 `\0`）并让文件指向敏感文件：例如模式输入 `s/{.*}/\0` 或 `s/{.*}/&`（应用会在其后补 `/g`）。
4. 读取响应 stdout：花括号内的原始内容（flag/密钥）原样出现在输出中。
5. 若 `&` 被过滤，试 `\0`；若两者都被转义，可尝试用分组反向引用构造恒等（如 `s/({.*})/\1/`，需 ERE 与 sed -E）或直接选不命中秘密的匹配规则（若服务端不强制匹配格式）。

## PoC

```http
POST / HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

pattern=s%2F%7B.%2A%7D%2F%5C0&file=%2Fproc%2Fself%2Fenviron
```

```text
# 等价的本地验证：
echo 'FLAG=XXXX{secret}' | sed 's/{.*}/\0/g'    # GNU sed：输出不变
echo 'FLAG=XXXX{secret}' | sed 's/{.*}/&/g'     # POSIX：输出不变
```

说明：案例页面构造的命令形如 `sed 's/{.*}/<替换文本>/g' <文件>`，服务端返回 stdout；`\0` 与 `&` 两种替换均在目标上取回 `/proc/self/environ` 中的 flag。

## 变体与关联

- **恒等写法变体**：`&`、GNU sed `\0`、带分组时 `s/({.*})/\1/`（ERE）；替换文本为空字符串并不等价——空串会把匹配删除，只有引用匹配本身才是无操作。
- **其他 sed 特殊字符**：替换文本里 `&` 需写成 `\&` 才表示字面量；反过来，若应用对 `&` 做了转义，则恒等替换失效，需换 `\0` 或分组引用。
- **命令执行方向的对照**：若用户输入能直接成为 sed 脚本（而不仅是替换文本），可用 GNU sed 的 `e` 命令执行 shell，见 `[[web-php-rce-sed-replacement-expression-e-command-injection]]`；本卡是另一方向——不改文件、只利用替换语义保留内容。
- **关联**：`[[ctf-web-php-str-replace-double-write-object-cast-md5-magic-hash]]` 等“替换/过滤逻辑被输入语义绕过”的同类题；日志脱敏/替换类功能中的恒等替换属于同一模式。
- **边界**：应用若对替换文本做转义（把 `&`→`\&`）、禁止读取系统文件、或回显前再做过滤/截断，则本手法失效。案例中通过 pattern/file 直接拼命令做命令注入的尝试均失败（带尾随 `/g` 导致 bad option、文件路径被当作整体检查），恒等替换是可行的读取路径。

## 检测与防御

- **防御**：不要把用户输入直接拼进 sed 表达式；替换文本使用转义后的字面量（`&`→`\&`）或改用不解析替换特殊字符的 API（awk `-v`、语言内字符串替换）；限制可读文件路径（白名单/固定目录），敏感文件不可由该功能读取；对替换文本做白名单。
- **检测**：请求参数中出现 `&`、`\0`、`\1` 等替换引用；短时间内对 `/proc/self/environ`、`/etc/passwd`、配置/密钥文件路径的替换请求；输出内容与输入替换文本不一致（说明发生了引用展开）。
