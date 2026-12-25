---
id: binary-pwn-stack-laas-ls-command-injection-andand-cat-flag
title: ls as a service（laas）命令注入：gets 输入经 run_cmd 拼进 system("ls %s")，无长度限制时用 && cat flag.txt 追加命令（strchr 只过滤 /，不影响）
type: scenario
domain: binary
path: binary/pwn/stack
technique: laas-run-cmd-system-andand-command-injection
tags:
- pwn
- command-injection
- system
- gets
- laas
- i386
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1354
  verified_at: '2026-12-17T09:31:37+08:00'
  notes: 已对照原文全文与 13 张图片核对：laas() 中 gets(&s)、strchr(&s,47) 命中则 puts("No slashes allowed") 否则 run_cmd(&s)；主函数 while(1) laas()；run_cmd 用 snprintf(&v2,7,"ls %s",a1)+system(&v2)（截断版本，&& cat flag.txt 被截为 "ls && " 失效）；无限长版本输入 && cat flag.txt 得到 ls && cat flag.txt 与原文 exp 一致。laas 为被分析程序自身函数名及 banner 字符串（ls as a service (laas)），判定为代码级标识符而非赛事题目名（原文各节仅用 pwn1-pwn5 序号标注）。无 CVE、无受影响版本；无 sources/source_url。
url: /docs/binary/pwn/stack/binary-pwn-stack-laas-ls-command-injection-andand-cat-flag/
draft: false
kb_aliases:
- laas 命令注入
- ls as a service
- run_cmd system 注入
- '&& cat flag.txt'
- ls 参数命令注入
- system("ls %s") 注入
---

## 一句话结论

“ls as a service”程序 `laas()` 用 `gets(&s)` 读参数，先用 `strchr(&s, '/')` 过滤斜杠（有则 "No slashes allowed"），否则交 `run_cmd(&s)` 把输入拼成 `"ls %s"` 后 `system()` 执行；在 xx 处没有长度限制的版本（pwn4）里，输入 `&& cat flag.txt`（不含 `/`）即让命令变成 `ls && cat flag.txt`，ls 成功后 cat 读出 flag——通过 shell 元字符注入追加命令。

## 原理

- 程序结构（IDA 反编译）：
  ```c
  int laas() {
    char s;                       // [esp+Bh] [ebp-Dh]
    puts("ls as a service (laas)(Copyright pending)");
    puts("Version 2: Less secret strings and more portable!");
    puts("Enter the arguments you would like to pass to ls:");
    gets(&s);
    if (strchr(&s, 47)) puts("No slashes allowed");
    else run_cmd((unsigned int)&s);
  }
  ```
  主函数 `while(1) laas();`。
- `run_cmd` 把参数拼进命令后 `system(&v2)`：pwn4 版本对 xx 处无长度限制（文章原话“因为这个 pwn4 没有限制 xx 处的长度”），输入完整保留。
- **注入**：命令为 `ls <input>`。输入 `&& cat flag.txt` → `ls && cat flag.txt`：先跑 ls（成功），`&&` 后再跑 `cat flag.txt`（当前目录，不含斜杠，不受 `strchr(&s,'/')` 影响）→ 输出 flag。
- **对照 pwn5**：同款 laas 但 run_cmd 用 `snprintf(&v2, 7, "ls %s", a1)` 截断成 6 字符（`ls ` + 3 字节），`&& cat flag.txt` 被截成 `ls && ` 失效——文章因此改走“栈干净 → ROP / 静态编译 ret2sc”，但未给出 pwn5 的完整利用（原文 exp 为空）。

## 触发条件

- 程序把用户输入拼进 `system()` 命令字符串（`ls %s` 之类）且无命令注入过滤；
- 只过滤了 `/` 等字符，未限制 shell 元字符（`&&`、`;`、`|` 等）；
- 拼接后的缓冲没有被截断（pwn4 无限长；pwn5 的 snprintf 7 字节会截断）。

## 利用步骤

1. 逆向 laas：gets 读 s；strchr(s,'/') 命中则拒绝；否则 run_cmd(&s)；run_cmd 里 `ls %s` → system。
2. 探测长度：确认 xx 处输入在拼接/system 时未被截断。
3. 输入 `&& cat flag.txt`（不用 `/`）：命令 `ls && cat flag.txt`，先 ls 成功，再由 `&&` 执行 cat 读 flag。
4. 若长度被 snprintf 截断（如 pwn5 的 7 字节），该注入不成立，只能另寻栈溢出/ROP。

## PoC

```text
&& cat flag.txt
```

（输入到 "Enter the arguments you would like to pass to ls:" 之后；pwn4 原文 exp 即此字符串。）

## 变体与关联

- 同题的截断变体（pwn5）：`snprintf(&v2, 7, "ls %s", a1)` 使注入被截成 "ls && "，文章称改走 ROP（“栈比较干净所以果断选择 rop，又因为是静态编译的所以可以直接进行 ret2sc”），但原文未给 exp。
- 命令注入绕过过滤的其它思路见 [[ctf-pwn-command-injection-filename-shell-quote-bypass]]。
- 系统命令拼接类漏洞同见 web 侧 system 拼接卡（如 [[web-php-rce-baijiacms-weixin-upload-filename-command-injection]]）。

## 检测与防御

- 不要把用户输入拼进 system()；用 execve 参数数组或 `ls -- <input>` 加转义；
- 过滤/转义 shell 元字符（&& ; | $ 反引号换行等），不能只滤 `/`；
- 检测：命令日志里 ls 后出现 && / ; / | 等元字符。
