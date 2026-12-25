---
id: web-generic-pandoc-format-arg-injection-include-after-body-file-read
title: pandoc 文档转换格式参数注入：拼进 -f 的格式串可附带 -A <文件>，借 --include-after-body 把任意本地文件并入 HTML 输出
type: scenario
domain: web
path: web/generic
technique: pandoc-format-arg-injection-include-after-body-file-read
tags:
- pandoc
- argument-injection
- command-injection
- file-read
- document-conversion
- markdown
- cli-option
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1408
  verified_at: '2026-12-20T06:06:33+08:00'
  notes: 已对照原文核对：AES-CBC Cookie vals 明文 JSON f/c/t、padding oracle 重加密、f 改为 markdown -A flag.txt 及 -A=--include-after-body 均与原文及官方手册一致；未在本地复现 padding oracle，通用技术卡无版本声明。
url: /docs/web/generic/web-generic-pandoc-format-arg-injection-include-after-body-file-read/
draft: false
kb_aliases:
- pandoc 参数注入
- pandoc -A include-after-body
- pandoc argument injection
- 文档转换参数注入
- markdown -A flag.txt
- 转码服务任意文件读取
- pandoc format option injection
---

## 一句话结论

在线文档转换服务把用户可控的“源格式”字段（如 `f: "markdown"`）不做校验就拼进 `pandoc -f <f> -t <t> -o <out>` 命令行时，在格式串里加空格即可追加 pandoc 选项：把 `f` 改成 `markdown -A flag.txt`，命令变为 `pandoc -f markdown -A flag.txt -t html4 ...`，pandoc 的 `-A/--include-after-body=FILE` 会把本地文件内容逐字并入输出（HTML 中位于 `</body>` 之前），转换结果回传给攻击者，即任意文件读取。

## 原理

- **命令行选项注入（argument injection）**：后端按字符串模板构造命令（或把拼接后的字符串按空格拆成 argv），用户可控的 `f`/`t` 被当作单个“格式名”插在 `-f`/`-t` 之后；字段里含空白时，后续 token 会被 CLI 当成独立选项，等价于攻击者给 pandoc 追加任意参数。
- **pandoc 的 `-A FILE, --include-after-body=FILE`**：pandoc 手册说明该选项把 FILE 内容逐字（verbatim）包含在文档体末尾（HTML 是 `</body>` 之前，LaTeX 是 `\end{document}` 之前），可重复使用以包含多个文件，并隐含 `--standalone`。因此 `-A <路径>` 是现成的“读服务端任意可读文件并回显到转换结果”的开关。
- **输入形态**：页面是 “Markdown (pandoc) → HTML 4” 的转换表单，提交后服务端下发加密 Cookie `vals`，其解密后的 JSON 为 `{"f": "markdown", "c": "...", "t": "html4"}`——`f`=from 格式、`c`=内容、`t`=to 格式。服务端把 `f` 拼进 pandoc 的 `-f` 参数，把 `t` 拼进 `-t`，因此只要能控制 `f`（原文为解密改写的加密 Cookie）就能注入。
- **不依赖 shell 元字符**：payload 只用空格 + 合法的 pandoc 选项（没有 `;`、`|`、`$()` 等），即使后端不走 shell、只是按空格切参数也成立；`-A` 也不是执行新命令，而是滥用 CLI 自身功能，容易绕过只过滤 shell 元字符的 WAF/黑名单。
- **原文链路**：因 `f` 存放在 AES-CBC 加密的 Cookie 中，作者先用 padding oracle 解密 `vals`，把 JSON 改成 `{"f": "markdown -A flag.txt", "c": "DDDD", "t": "html4"}` 再重加密（`padding_oracle.py` 的 `craft`），替换 Cookie 后请求 `/convert`，`flag.txt` 内容被并入输出页面拿到（padding oracle 细节见「变体与关联」）。

## 触发条件

- 应用接受用户输入（表单、API 字段或加密 Cookie 内的状态）作为 pandoc 等文档 CLI 的参数（`-f`、`-t`、`--lua-filter`、`-o` 等），未做枚举白名单、未拒绝空白；
- 后端把该值拼接进命令字符串（shell）或按空白拆分为 argv，而不是把受控枚举值作为单个参数传入；
- 转换后的文档回传给攻击者（直接响应或下载链接），且服务进程对目标文件（flag、/etc/passwd、源码、配置）有读权限；
- pandoc 的 `-A`/`--include-after-body` 未被 wrapper 脚本禁用。

## 利用步骤

1. 观察转换页面与请求：from 选项提示 “Markdown (pandoc)”、to 为 “HTML 4”，提交 `AAAABBBBCCCCDDDD` 后响应带 `Set-Cookie: vals=<hex>`，推断后端执行 `pandoc -f <f> -t <t> -o <out>`。
2. 找到能影响 `-f`（或 `-t`）的输入：本例是加密 Cookie `vals`，其明文 JSON 的 `f`/`c`/`t` 对应表单的 from/content/to；若参数为明文则直接改。
3. 构造 `f = "markdown -A flag.txt"`（读任意路径则 `-A /etc/passwd`），其余字段保持不变；若字段在加密 Cookie 里，用 padding oracle 解密并重加密（明文长度可变，`craft` 会按新明文重新分块）。
4. 携带伪造后的 Cookie（`Cookie: vals=<新 hex>`）请求转换接口（本例 `GET /convert`），在响应 HTML 的输出末尾读取被包含的文件内容。
5. 按需换其它路径读源码/配置/密钥；`-A` 可重复使用以包含多个文件。

## PoC

```
# 原始明文 JSON（位于加密 cookie vals 内）
{"f": "markdown", "c": "AAAABBBBCCCCDDDD", "t": "html4"}

# 篡改后
{"f": "markdown -A flag.txt", "c": "DDDD", "t": "html4"}

# cookie 加密时用 padding oracle 重加密（原文思路，padding_oracle.py）
plain     = b'{"f": "markdown", "c": "AAAABBBBCCCCDDDD", "t": "html4"}'
plain_new = b'{"f": "markdown -A flag.txt", "c": "DDDD", "t": "html4"}'
cipher_new = oracle.craft(cipher, plain, plain_new)

GET /convert HTTP/1.1
Host: target
Cookie: vals=<cipher_new 的 hex>
```

服务端等效命令：

```
pandoc -f markdown -A flag.txt -t html4 -o <out>
```

（`-A flag.txt` 即 `--include-after-body=flag.txt`，文件内容出现在输出 HTML 的 `</body>` 之前。）

## 变体与关联

- **同源选项注入**：任何把用户值拼进 CLI 参数的转换/编译服务同理——pandoc 的 `--lua-filter`（加载 Lua 滤镜可进一步执行代码）、`-o`（任意写）、`--reference-doc`；LaTeX 编译的 `\input`/`\write18` 见 web/generic/latex 目录；mmark 的 `{{filename}}` 包含指令见 web/generic/file-inclusion；docx 转换器的图片路径 LFI 见 web/generic/ssrf；curl 选项注入 `-F @file` 外带见 web-generic-command-injection-curl-url-option-injection-f-upload-file；LibreOffice 预览的命令拼接见 web/php/rce 下文档预览卡。
- **上游加密状态篡改**：本例 `f` 藏在 AES-CBC 加密 Cookie 里，用 `Invalid padding bytes.` 报错作 padding oracle、配合 `json_alphabet` 优化字母表解密并 `craft` 重加密，属 crypto/aes 下 padding oracle 系列卡的典型应用；Cookie 为明文参数时可省去此步。
- **变体**：`-t` 字段同理可注入；若后端明确走 shell 且允许特殊字符，可进一步尝试用 shell 元字符或 `--lua-filter` 指向可控文件升级为命令执行（需以实际过滤条件为准）。

## 检测与防御

- 对 `-f`/`-t` 做严格枚举白名单（只允许 `markdown`、`html` 等固定值），绝不把用户输入拼接进命令行；
- 用参数数组调用（`subprocess.run(["pandoc", "-f", fmt, "-t", to, ...])`），`fmt` 来自服务端白名单，并拒绝含空白/引号/`-` 前缀的值；
- 若必须允许多种格式，用独立低权限沙箱运行 pandoc，敏感文件（flag、密钥）不可被服务账号读取；
- 加密 Cookie 增加完整性校验（HMAC/AEAD），并在服务端校验解密后 JSON 各字段的值域；
- 日志监控转换参数中的 `-A`、`--include`、`--lua-filter` 及含空白的格式串。
