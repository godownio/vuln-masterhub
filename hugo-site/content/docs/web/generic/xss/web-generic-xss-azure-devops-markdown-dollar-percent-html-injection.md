---
id: web-generic-xss-azure-devops-markdown-dollar-percent-html-injection
title: Azure DevOps Markdown 渲染未转义（CVE-2019-0742）：pull request 描述里 `$%<img src=1>$` 让 HTML 标签穿透渲染成存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: azure-devops-markdown-dollar-percent-html-tag-bypass
tags:
- xss
- stored-xss
- markdown
- azure-devops
- cve
- html-injection
- dollar-percent
cve:
- CVE-2019-0742
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1351
  verified_at: '2026-12-17T08:07:53+08:00'
  notes: 已对照原文全文与全部 6 张图片核对：$%<img src=1>$ 预览出现 % 图片占位、$%<img src=x onerror=alert(1)>$ 被 CSP 拒（script-src 含 nonce 使 unsafe-inline 忽略）、$%<script>alert(1)</script>$ 报 unsafe-eval（vss-bundle globalEval/domManip 堆栈）、时间线（2019-01-19 报送、02-06 标记 CVE-2019-0742、02-26 公开）均与原文/截图一致；cve 字段 [CVE-2019-0742] 与原文一致，SaaS 无版本区间未设 affected_versions 正确；无 sources/source_url/原文链接；未执行原文 payload
url: /docs/web/generic/xss/web-generic-xss-azure-devops-markdown-dollar-percent-html-injection/
draft: false
kb_aliases:
- CVE-2019-0742
- Azure DevOps XSS
- Azure DevOps markdown XSS
- $% 包裹 HTML 渲染绕过
- markdown 描述字段 XSS
- dev.azure.com XSS
---

## 一句话结论

Azure DevOps（dev.azure.com）在创建/编辑 pull request 时，描述（Description）字段按 Markdown 渲染；渲染器没有正确转义某些字符——把 HTML 标签夹在两个 `$` 和一个 `%` 之间（`$%<img src=1>$`）即可让 HTML 原样出现在响应页面里，形成存储型 XSS（CVE-2019-0742）；真正的脚本执行还需配合其 CSP 的绕过（见关联卡）。

## 原理

- **输入点**：dev.azure.com 的 pull request 描述编辑框（Description，提示 “Markdown supported. Drag & drop, paste, or select files to insert.”）。内容保存后由 Markdown 渲染器转成 HTML，展示给访问该 PR 的其他人——存储型。
- **渲染器转义缺陷**：作者把公开 XSS payload 列表直接粘进 Markdown 后大多被转义/无反应；逐步缩短后发现把 HTML 放在 `$%` 与 `$` 之间（`$%<img src=1>$`）时，渲染器会把它当普通内容输出，`<img>` 标签原样进入 DOM（编辑器预览左下角出现 `%` 开头的图片占位符）。可复现的触发形态即 `$%<HTML>$`（前后各一个 `$`，`%` 紧跟第一个 `$`）。原文未给出渲染器源码级原因，只说明“markdown 的渲染未能很好地转义某些字符”。
- **单纯 HTML 注入不会直接执行**：dev.azure.com 有严格 CSP：`script-src 'unsafe-inline' *.visualstudio.com *.dev.azure.com dev.azure.com ... 'nonce-...'`。因为 source list 里带 nonce，`'unsafe-inline'` 被浏览器忽略 → `<img onerror=...>` 这类内联事件被拒；`<script>alert(1)</script>` 也因不允许 `'unsafe-eval'` 被拒（控制台报 Refused to execute a string as JavaScript because 'unsafe-eval' is not an allowed source of script）。
- **完整利用**：HTML 注入点 + CSP 绕过（`<iframe srcdoc="<script src='https://dev.azure.com/...仓库文件...'>">`，见 [[web-generic-xss-csp-allowlist-srcdoc-script-src-whitelisted-repo-file]]）组合后弹窗 `dev.azure.com`。

## 触发条件

- Azure DevOps 站点（dev.azure.com）的 Markdown 渲染字段（pull request 描述等）处于存在该转义缺陷的版本（微软 2019-02-06 标记 CVE-2019-0742 并修复）。
- 受害者（如 PR 评审者）浏览被渲染的页面；payload 保存后对他人生效（存储型）。
- 要执行 JS 还需绕过站点 CSP（仅有 HTML 注入只是标记注入）。

## 利用步骤

1. 在 dev.azure.com 创建 pull request（或编辑 PR 描述），Description 填 `$%<img src=1>$` 并保存。
2. 打开渲染后的 PR 页面（或编辑器预览），确认 `<img>` 标签被渲染成元素而非文本——Markdown 转义被绕过。
3. 换成 `$%<img src=x onerror=alert(1)>$`，看控制台：事件处理器被 CSP 拒绝（nonce 使 unsafe-inline 失效）；`$%<script>alert(1)</script>$` 也因 unsafe-eval 被拒。
4. 改走 CSP 允许的白名单域脚本执行：用 `<iframe srcdoc="<script src='https://dev.azure.com/.../1.js...'>"></iframe>` 包进 `$%...$` 提交，访问后弹窗。

## PoC

```markdown
$%<img src=1>$
```

```text
# 渲染结果：HTML 标签原样出现在 DOM（示意）
<img src=1>
```

```text
# 带事件处理器时被 CSP 拦截（Chrome 控制台，原文截图）
$%<img src=x onerror=alert(1)>$
Refused to execute inline event handler because it violates the following Content Security Policy directive:
"script-src 'unsafe-inline' *.visualstudio.com *.dev.azure.com dev.azure.com https://cdn.vsassets.io ... 'nonce-JNv3ZUluxXSBwNijHMtlKg=='".
Note that 'unsafe-inline' is ignored if either a hash or nonce value is present in the source list.
```

## 变体与关联

- 变体：其它 Markdown 渲染器的转义/解析缺陷可参考 [[web-generic-xss-marked-sanitize-html-node-html-parser-mxss]]（marked + sanitize-html 重解析 mXSS）、[[web-generic-xss-goldmark-markdown-entity-url-check]]（Goldmark 实体还原与危险协议检查顺序）、[[web-generic-xss-markdown-image-url-attribute-breakout]]（图片语法 URL 属性逃逸）、[[web-generic-xss-img-shorttag-url-attribute-injection]]（自定义 `[img|URL|alt]` 渲染属性逃逸）。
- 关联：[[web-generic-xss-csp-allowlist-srcdoc-script-src-whitelisted-repo-file]]（同文 CSP 绕过：srcdoc iframe + 白名单域仓库文件）。
- 边界：CSP 未被绕过时 HTML 注入不直接执行 JS；渲染器修复该转义缺陷后 `$%<...>$` 失效。

## 检测与防御

- 检测：Markdown 输入/存储内容中出现 `$%<`、`$%<img`、`$%<script`、`$%<iframe` 等模式；渲染后的 DOM 出现本不该出现的原始 HTML 标签（img/iframe/script）。
- 防御：Markdown 渲染器按输出上下文严格转义并用白名单 sanitizer（去掉 on* 事件属性、script、iframe、srcdoc 等）；前端渲染后二次 HTML 净化；CSP 用 nonce + strict-dynamic 而不是靠 `'unsafe-inline'`；对渲染器做模糊测试与回归。
