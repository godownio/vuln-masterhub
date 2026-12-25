---
id: web-generic-ssrf-puppeteer-screenshot-host-includes-empty-file-view-source-range
title: 'Puppeteer 截图 SSRF：String.includes 主机校验被 file:// 空 host 绕过，view-source: 取源码、Range 头分片读大文件'
type: scenario
domain: web
path: web/generic/ssrf
technique: puppeteer-screenshot-ssrf-includes-empty-host-file-view-source-range
tags:
- web
- ssrf
- puppeteer
- chrome
- file-read
- host-validation-bypass
- view-source
- range-header
- localhost
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T21:02:24+08:00'
  notes: 已对照原文对应源码/截图核对：checkURL 用 config.SERVER_HOST.includes(new URL(shooturl).host)、SERVER_HOST 默认 localhost（config.js 截图 08）、puppeteer 截图且 header 取自请求头、file:///etc/passwd 读取（截图 04）、view-source 读源码（截图 07，PWD 输出应用工作目录）、config.js 的 FLAG_PATH/FLAGFILENAME 与 express.static(FLAG_PATH)（截图 08）、Range 头分片在约 2000 字节处读到 flag（截图 10）均与原文一致；卡内端口/文件名/UUID 均以占位符代替，未抄原文 flag 与路径值；空 host 使 includes 空串为真是对原文代码的正确解释。卡内无比赛名/题目名/作者名/来源 URL/文章 ID/靶机 IP；domain=web 与 path 首段一致；原文未声明受影响版本，未填 affected_versions 正确；dedup duplicate 仅自身，related 的 URL userinfo 前缀绕过与快照回显 SSRF 卡非同链。
url: /docs/web/generic/ssrf/web-generic-ssrf-puppeteer-screenshot-host-includes-empty-file-view-source-range/
draft: false
kb_aliases:
- 截图 SSRF
- 空 host 绕过 includes 校验
- file:// 空 host
- view-source: 读源码
- Range 头分片读文件
---

## 一句话结论

服务端用 `new URL(shooturl)` 后以 `config.SERVER_HOST.includes(myURL.host)` 做“只许本机”校验、再让 Puppeteer（Chrome）访问并截图回传时：`file:///etc/passwd` 这类 URL 的 `host` 是空串，而 `'localhost'.includes('')` 为 true，校验被直接绕过 → file:// 任意文件读取；`view-source:` 前缀可让 Chrome 把页面以源码文本呈现；随页面请求原样带出的 `Range` 头能把大文件按字节区间切分，逐段把藏在文件后部的内容滚进截图视口。

## 原理

- **校验缺陷**：`new URL('file:///etc/passwd').host === ''`。`String.prototype.includes('')` 恒为 true（任何字符串都包含空串），所以 `'localhost'.includes(myURL.host)` 对 file:// URL 成立，能进入 Puppeteer。把子串包含（includes/前缀）当主机白名单本身也不安全：`local`、`o` 等子串同样能过。
- **Puppeteer 截图即回显通道**：shoot 功能用服务器上的 Chrome 打开用户给的 URL 并把页面截图返回给用户；header 取自发起请求时的请求头（原文：“header 取自发送 url 时的 header”），所以攻击者可给页面请求注入 `Range` 等头。浏览器渲染 file:// 的本地文件与目录列表（目录会列文件名），截图里即可读出内容。
- **view-source:**：`view-source:file:///...` 或 `view-source:http://...` 让浏览器把响应源码当文本渲染，避免被 HTML 上下文解释/标签化；原文用 `process.env.PWD` 拿到工作目录后，正是用 view-source 读出源码/路径。
- **为什么需要 Range 头**：flag 被填充成很大的文本文件，目标内容在约 2000 字节处，截图只能看到视口顶部的若干行。app 里 `.use(express.static(config.FLAG_PATH))` 把 flag 所在目录挂成了静态目录，于是可用 `http://localhost:<port>/<FLAGFILENAME>` 通过 HTTP 请求；对同一 URL 发送不同 `Range: bytes=a-b`，响应字节窗口前后移动，目标内容就被滚入视口，逐段试到即读出 flag。
- **拿到路径的路径**：先 file:// 直接读 `/etc/passwd` 验证任意文件读；再读应用源码（如 `config.js`）或利用同题模板注入的 `process.env.PWD` 得到工作目录，拿到 `FLAG_PATH`、`FLAGFILENAME` 等常量后拼出静态目录下的 flag URL。

## 触发条件

- 存在“访问用户 URL 并截图/渲染回显”的功能（Puppeteer/Playwright/无头 Chrome），主机校验依赖 `includes`/前缀类子串判断而非严格相等或白名单。
- 未限制协议，可传 `file:`（且 Chrome 未禁用本地文件访问）。
- 截图/渲染结果可回传；页面请求头可被外部请求头影响（如 Range）。
- 目标静态目录或本地文件系统中存在可读目标。

## 利用步骤

1. 找到 shoot 入口，确认校验为 `config.SERVER_HOST.includes(new URL(url).host)`，`SERVER_HOST` 为 `localhost`。
2. 提交 `file:///etc/passwd`，确认 host 为空串可过校验、截图返回文件内容（任意文件读）。
3. 用 `view-source:file:///<app>/config.js`（工作目录可由 `process.env.PWD` 或 `/proc/self/cwd` 得到）读应用源码，拿 `FLAG_PATH`、`FLAGFILENAME`；原文工作目录为 `/home/pptruser/app/<app>`。
4. 依 app 的 `express.static(FLAG_PATH)` 拼出 `http://localhost:<port>/<FLAGFILENAME>`。
5. 对同一 URL 反复发带 `Range: bytes=start-end` 的 shoot 请求（窗口约几百字节，从 0 逐步后移到 ~2000），截图随窗口滚动，看到 `flag{...}` 样式的串即停。
6. 记录并验证。

## PoC

```text
# 1) 空 host 绕过 + 任意文件读
POST /shoot
url=file:///etc/passwd
-> 截图返回 /etc/passwd 内容

# 2) view-source: 读源码（工作目录来自模板注入的 process.env.PWD）
url=view-source:file:///home/pptruser/app/<app>/config.js
-> 截图显示 config.js 文本（含 FLAG_PATH / FLAGFILENAME）

# 3) express.static(FLAG_PATH) + Range 头分片滚动
POST /shoot
Range: bytes=1800-2100
url=http://localhost:<port>/<FLAGFILENAME>
-> 逐步改变 bytes 起点/终点，约 2000 偏移的窗口内出现 flag
```

（端口、文件名按实际目标替换；原文未给具体端口与文件名。）

## 变体与关联

- 原题的前置模板注入（`#{ }` 包裹 + 仅字母数字点，用 `this`/`process.env` 拿 `FLAGFILENAME`）见 [[web-nodejs-ssti-pug-hash-wrap-alnum-dot-process-env-leak]]。
- 主机白名单子串缺陷的其它形态：`trusted.com.attacker.com` 跳过前缀白名单，见 [[web-generic-ssrf-hostname-subdomain-prefix-allowlist-bypass]]。
- 浏览器型 SSRF 打内网/白名单绕过，参见 [[web-generic-ssrf-bot-pages-dev-allowlist-internal-service]]。
- 若禁了 file:// 或做了严格 host 白名单：回到常规 SSRF 打内网/云元数据；若截图被裁成固定视口，Range/分段同样适用；也可以用 `view-source:` 变体读前端 JS 找更多接口。
- 边界：三斜杠 `file:///` 的 host 才是空串（`file://host/path` 的 host 是 host）；Chrome 对 file:// 目录列出的条目可能受权限限制。

## 检测与防御

- 检测：shoot 参数里出现 `file:`、`view-source:`、空 host URL；shoot 请求携带 `Range` 头；Chrome 进程以服务账号访问本地文件。
- 防御：协议白名单只放 http/https；主机校验用 `new URL(u).hostname === 允许值` 或严格白名单（不要 includes/endsWith）；解析后拒绝内网/回环 IP（防 DNS rebinding 也要考虑）；浏览器用低权限独立用户运行并禁用 file://；不要把外部请求头直通给页面请求；flag 目录不要 `express.static` 挂在 Web 根下。
