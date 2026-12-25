---
id: web-generic-command-injection-find-exec-argument-injection
title: Java ProcessBuilder 把用户 options 追加到 find 命令：注入 find 的 -exec 参数执行任意系统命令
type: scenario
domain: web
path: web/generic
technique: find-exec-option-argument-injection
tags:
- command-injection
- argument-injection
- find
- processbuilder
- java
- exec
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1219
  verified_at: '2026-12-14T05:51:11+08:00'
  notes: 已对照原文与全部9张截图核对：ProcessBuilder把options追加到find . -type d后，-exec cat /etc/passwd ; 回显passwd；原文未标版本
url: /docs/web/generic/web-generic-command-injection-find-exec-argument-injection/
draft: false
kb_aliases:
- find -exec 参数注入
- 参数注入 -exec
- ProcessBuilder 参数注入
- find 命令注入
---

## 一句话结论

服务端以 `find . -type d` 为基础命令，把请求参数 `options` 直接追加后交给 `java.lang.ProcessBuilder` 执行；虽然用户输入只能作为 find 的参数、无法拼入 shell 元字符，但 find 自身的 `-exec <command> ;` 选项可以被注入，攻击者提交 `options=-exec cat /etc/passwd ;` 就能在服务器上执行任意系统命令。

## 原理

- **参数注入（argument injection）**：命令主体固定为 find，用户可控的是"参数"。不需要 `;`、`|`、`$()` 等 shell 元字符（ProcessBuilder 也不经过 shell），利用的是目标程序自身的功能选项。
- **find 的 -exec**：`-exec command ;` 让 find 对每个匹配到的路径执行 command，`;` 是 -exec 的终止符（在 argv 中作为独立参数传入即可，无需 shell 转义）。最终执行的 argv 形如 `find . -type d -exec cat /etc/passwd ;`，find 遍历目录时就会执行 `cat /etc/passwd`。
- **为什么能得逞**：开发者通常认为"参数追加到 find 后面就只是筛选条件"，忽略了 find 还支持 -exec/-ok/-execdir/-delete 等会改变行为的选项；只要用户输入未以 `--` 截断或白名单限制，就能注入选项。
- **危害**：以 Web 服务进程权限执行任意命令（读取配置文件、写 webshell、反弹 shell）。

## 触发条件

- 用户输入作为 argv 参数追加到 find（或其它支持命令执行的工具）之后，未做选项白名单限制；
- 目标系统为 GNU find（支持 -exec）；
- Web 进程有执行外部命令的权限。

## 利用步骤

1. 找到接收 options 等参数并拼到 find 命令后的接口（本例为 POST /day15）。
2. 提交 `options=-exec cat /etc/passwd ;`。
3. 响应中的目录列表后附带了 /etc/passwd 内容，证明命令执行。
4. 替换为读取 web.xml、写入 JSP、反弹 shell 等命令（-exec 每条匹配项都会执行一次，可用 `-exec sh -c '...' ;` 组合）。

## PoC

```http
POST /day15 HTTP/1.1
Content-Type: application/x-www-form-urlencoded

options=-exec cat /etc/passwd ;
```

等价 argv：`["find", ".", "-type", "d", "-exec", "cat", "/etc/passwd", ";"]`。

## 变体与关联

- `-ok` 是交互式确认版（需 tty 确认，一般不用）；`-execdir` 在文件所在目录执行；`-delete` 可删除文件。
- 同类参数注入面：`tar --checkpoint-action=exec=...`、`curl -o <任意路径>`、`rsync -e`、`git -c core.pager=...`、`zip -T -TT 'cmd'` 等——凡是"用户可控参数交给功能丰富的命令"都可能被注入选项。
- 若接口用 shell 拼接（Runtime.exec 单字符串/`sh -c`），还可直接使用 `;`、`|`、反引号，属经典命令注入（见 web/generic 其它 command-injection 卡）。

## 检测与防御

- 修复：不要把用户输入直接作为命令行参数；对 options 做枚举白名单（如只允许 `-name`、`-maxdepth` 等固定形式），用户值只作为固定选项的参数值传入并校验不以 `-` 开头；find 表达式部分仍会解析 `-exec` 等选项，不能靠简单加分隔符解决，根本方法是白名单或改用 Java NIO 遍历目录。
- 加固：Web 进程最小权限运行；seccomp/AppArmor 限制子进程执行；用 Java NIO 目录遍历替代外部 find。
- 检测：进程树中出现 find -exec；Web 日志中参数含 `-exec`、`-execdir`、`--checkpoint-action` 等敏感选项。
