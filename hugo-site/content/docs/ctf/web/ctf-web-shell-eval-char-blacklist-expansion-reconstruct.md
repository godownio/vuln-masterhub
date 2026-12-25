---
id: ctf-web-shell-eval-char-blacklist-expansion-reconstruct
title: eval 型 shell 字符黑名单下的命令重构：命令替换与 $(<file) 文件内容当命令、${IFS}/Tab 与管道代替空格分号、printf/perl 十六进制与嵌套 eval 生成被禁字符
type: scenario
domain: ctf
path: ctf/web
technique: eval-char-blacklist-expansion-reconstruct
tags:
- ctf
- command-injection
- waf-bypass
- shell
- bash
- blacklist
- command-substitution
- ifs
- hex-encoding
- eval
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1177
  verified_at: '2026-12-13T17:57:45+08:00'
  notes: 已对照原文截图核对：level2 的 IFS/管道/命令替换与 level4 的 perl 十六进制+双层 eval 均与原文一致；perl 解码路径已按截图修正为 /home/level4/flag.txt
url: /docs/ctf/web/ctf-web-shell-eval-char-blacklist-expansion-reconstruct/
draft: false
kb_aliases:
- eval 命令拼接字符黑名单绕过
- bash 字符黑名单 jail
- $(<file) 文件内容当命令
- IFS 代替空格
- Tab 代替空格
- 管道代替分号
- printf 十六进制编码绕过
- perl 十六进制构造命令
- 嵌套 eval 绕过输出重定向
---

## 一句话结论

当交互脚本对输入做字符黑名单检查（禁掉若干字母、引号、分号、`&`、`<`、`>`、`/`、`$`、空格等）后再用 `eval` 或反引号执行时，黑名单只匹配字面输入，而 shell 会对展开后的文本再做一次解析：用 `$()`/反引号引入新的命令上下文、用 `$(<file)` 把文件内容读进命令位、用 `${IFS}`/Tab 代替被禁空格、用 `|` 代替被禁的 `;`/`&`、用 printf/perl 的 `\xNN` 在运行期拼出被禁字符再交给下一层 eval，就能在输入里不出现任何被禁字符的情况下执行任意命令或读出文件。

## 原理

- **检查与执行存在解析深度差**：黑名单 `[[ $1 == *[bdksc';'&' ']* ]]` 这类判断是对字面字符串做字符类匹配；真正执行时 shell 还要做参数展开、命令替换、分词、去引号、重定向解析，`eval` 更会把参数字符串重新当成一段脚本解析。黑名单看到的是"编码前"的文本，执行的是"展开后"的文本，这就是所有绕过的共同前提。
- **空格 → Tab / `${IFS}`**：Tab 与 `${IFS}` 展开出的默认空白同样是分词符，可替代被禁的普通空格分隔命令与参数，字面上不含空格字符。
- **分号/& → 管道 `|`**：管道能把前后命令串成一条流水线，且常不在黑名单内；`|cat<Tab>/path/flag.txt` 把 cat 放到管道右侧执行，效果等同于串接一条命令。
- **命令替换引入新上下文**：反引号与 `$()` 内的文本会被当作独立命令执行，结果作为文本参与外层解析。外层即使限制某些命令字面，也可以把命令放进替换里先执行、由结果充当外层命令的参数或命令本身。
- **文件内容当命令/参数**：`$(<file)` 是 bash 的内置优化读文件替换（等价 `$(cat file)` 但不出现命令名），替换结果就是文件内容；`eval $(<flag.txt)` 会把文件内容当命令执行，命令不存在时的错误信息恰好包含文件内容（配合 `2>&0` 把 stderr 复制到 fd0 回显）。`eval uniq flag.txt >&0` 则借 `uniq` 对单文件参数输出整份内容、再经 `>&0` 写回终端。
- **十六进制晚绑定**：printf 自己解释格式串中的 `\xNN`，`printf \x65\x78\x65\x63\x20\x62\x61\x73\x68\x0a` 输出 `exec bash`，输入里没有出现命令字母组合；输出先被 jail 的变量捕获，下一轮 `eval $output` 执行。perl 的 `print "\xNN"` 同理可生成含 `/ < > 空格` 的完整命令（如 `cat /path/flag.txt > /dev/tty`），被禁符号只在运行期出现。注意 `read` 默认不带 `-r` 会剥掉一层反斜杠：终端里要输入 `\\x65`，存入变量的才是 `\x65`。
- **嵌套 eval 分层解析**：`eval eval `perl -e 'print "..."'`` 中反引号先执行 perl 产出命令文本，第一层 eval 把分词后的结果拼回命令串并重新解析（让 `>` 等在第二段解析中成为重定向），第二层 eval 执行真正的命令；'生成'与'解析/执行'分层，绕过对字面字符的检查以及 jail 在外层附加的重定向。

## 触发条件

- 过滤是字面子串/字符类匹配，而不是对解析后命令的校验；执行端使用 `eval` 或反引号，存在二次解析。
- 至少一种展开原语可用：命令替换（`$()`/反引号）、`${IFS}`/Tab、管道 `|`、`<` 重定向（若未被禁）。
- 若连 `< > & $` 都被禁，则需要编码原语（printf/perl）把被禁符号延后到运行期生成，且至少要能执行 printf/perl 其中之一且反引号或 eval 可用。
- 目标文件对当前用户可读；输出通道可用（否则配合 fd 重定向找回显）。

## 利用步骤与 PoC

1. 用无害输入探测过滤字符集与执行方式：单引号、空格、Tab、`|`、`$`、单个反引号是否被拦；确认输入最终进入 eval 还是直接反引号执行。
2. 只禁空格：`` `cat${IFS}/home/level2/flag.txt` `` 或 `` `cat<Tab>/home/level2/flag.txt` ``；只禁分号与 `&`：`|cat<Tab>/home/level2/flag.txt`。
3. 命令替换本身可用时：`` `cat</home/level2/flag.txt` `` 或 `$(cat</home/level2/flag.txt)`，替换结果作为外层命令的一部分被求值。
4. 读文件内容当命令/输出：`eval $(</home/level3/flag.txt) 2>&0`（flag 作为命令名执行失败，报错带内容并复制到 fd0）；`eval uniq flag.txt >&0`。
5. 字母与符号都被禁时用十六进制：先发 `printf \\x65\\x78\\x65\\x63\\x20\\x62\\x61\\x73\\x68\\x0a`（终端输入写 `\\x`，`read` 剥一层后为 `\x`），其输出 `exec bash` 被变量捕获，下一轮发 `eval $output` 得到不受黑名单约束的新 bash，再 `cat flag.txt > $(tty)`。
6. 生成含重定向的完整命令：`eval eval `perl -e 'print "\\x63at \\x2fhome\\x2flevel4\\x2fflag.txt \\x3e \\x2f\\x64ev\\x2ftty"'``——perl 运行期解出 `cat /home/level4/flag.txt > /dev/tty`，经两层 eval 解析执行，输入里不含 `/ < >` 等被禁字符。
7. 若最终命令输出仍被吞（stdout 进变量、stderr 进 /dev/null），用 fd 重定向把结果送回终端（见关联卡）。

## 变体与关联

- `$()` 可嵌套且可读性优于反引号；反引号在旧脚本/黑名单只查 `$(` 时是替代。
- `${IFS}` 的变体包括 `${IFS:0:1}`、`$'\t'` 等（取决于单引号/`$` 是否被禁）；`<` 可用时还要试 `<> file`、`<<<`。
- 更极端的"无字母数字"命令构造见 `ctf-web-shell-arithmetic-expansion-no-alnum-string` 与 `ctf-web-shell-variable-herestring-no-alnum-command`（前波已验证卡，本波未新建）。
- 关联：输出回显恢复见 `ctf-web-shell-captured-output-fd-tty-recovery`；花括号拼词与跨会话读文件见 `ctf-web-shell-brace-expansion-http-cross-session-file-read`。

## 检测与防御

- 不要 `eval`/反引号执行用户输入；受限执行器应按 allowlist 直接 `exec` 参数数组，不经过 shell，从根上消除二次解析。
- 若必须检查命令文本，应针对解析后的形态（分词结果、展开结果）做白名单校验，而不是字符黑名单；字符黑名单在原理上不可靠（Tab、IFS、管道、替换、编码都能补位）。
- 在受限环境中禁用不必要的解释器（perl/python）、关闭控制终端、把 0/1/2 全部重定向到空设备。
- 日志检测：受限输入中出现 `$(`, 反引号, `${IFS}`, Tab 分隔, `\x` 十六进制串, `printf`, `perl -e` 组合，或 eval 后重复出现 eval 的嵌套结构。
