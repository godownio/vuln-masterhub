---
id: web-generic-ssti-twig-symfony-file-excerpt-arbitrary-file-read
title: Symfony Twig file_excerpt 过滤器任意文件读取：SSTI 中 srcContext=-1 经 highlight_file 整文件回显
type: scenario
domain: web
path: web/generic/ssti
technique: twig-symfony-file-excerpt-arbitrary-file-read
tags:
- ssti
- php
- twig
- symfony
- arbitrary-file-read
- filter
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1198
  verified_at: '2026-12-14T00:14:33+08:00'
  notes: 已对照原文全文与全部14张图片核对：Symfony twig-bridge filters 列表、file_excerpt 文档（srcContext=-1 显示整文件）、FileExcerptExtension::fileExcerpt 的 is_file/is_readable 与 @highlight_file 实现、邮件正文回显 /etc/passwd 全文（含 flag 行）均与卡一致；phar 反序列化仅为原文推测未写入步骤。未验证点：PoC 未在本机复跑
url: /docs/web/generic/ssti/web-generic-ssti-twig-symfony-file-excerpt-arbitrary-file-read/
draft: false
kb_aliases:
- file_excerpt 任意文件读取
- Twig 读 /etc/passwd
- Symfony Twig 文件读取
- srcContext -1 整文件
- highlight_file 模板过滤器
---

## 一句话结论

Symfony 的 twig-bridge 注册了 `file_excerpt` 过滤器，其实现 `fileExcerpt()` 在 `is_file() && is_readable()` 通过后直接 `@highlight_file($file, true)` 读取文件，并按行号截取片段；模板注入时传 `srcContext=-1`（原文 payload 为 `{{'/etc/passwd'|file_excerpt(-1,-1)}}`）即可把任意可读文件整文件回显到渲染结果/邮件正文，无需 RCE 即可读取配置、密钥与 flag 等敏感文件。

## 原理

- Symfony 通过 `symfony/twig-bridge` 在标准 Twig 之外扩展了一批过滤器，`file_excerpt` 是其中之一（文档签名 `{{ file|file_excerpt(line, srcContext = 3) }}`）。
- 实现 `FileExcerptExtension::fileExcerpt(string $file, int $line, int $srcContext = 3)`：`if (is_file($file) && is_readable($file)) { $code = @highlight_file($file, true); ... }`——路径直接来自模板参数，只校验"是文件且可读"，没有任何目录限制或白名单，读取权限即 PHP 进程权限。
- `highlight_file` 会把整个文件读入并按行生成 HTML；随后实现按 `line` 与 `srcContext` 截取行片段。`srcContext=-1` 的语义是"显示整个文件"，配合 `line=-1` 即输出全文。
- 成立前提是攻击者已能把 Twig 表达式放进被渲染的模板源码（SSTI），例如经邮箱 local part、动态 `createTemplate`、后台模板编辑等入口；`file_excerpt` 是 Symfony 环境特有、常被忽略的读取原语。
- 危害：读取任意可读文件（/etc/passwd、应用 `.env`、数据库配置、密钥、flag），为后续登录/伪造/RCE 提供凭据；在只能注入模板而命令函数被禁用时尤其有价值。

## 触发条件

- 应用使用 Symfony + Twig，且注入点能把用户输入作为模板源码渲染（SSTI）。
- Symfony twig-bridge 的 `file_excerpt` 过滤器可用（Symfony 默认集成），模板未被严格沙箱禁用该过滤器。
- 目标文件对 PHP 进程可读；渲染结果可观测（页面回显、邮件正文、带外等）。

## 利用步骤

1. 确认 Twig 模板注入与回显渠道（页面/邮件/日志）。
2. 用 `{{'/etc/passwd'|file_excerpt(-1,-1)}}` 验证任意文件读取。
3. 替换路径读取目标：应用 `.env`、`config/parameters.yaml`、数据库配置、SSH 密钥、flag 文件等。
4. 若输出被截断或转义，可调整 `line` 与 `srcContext` 读取指定行区间，或把结果继续交给其它过滤器处理。

## PoC

```twig
{{'/etc/passwd'|file_excerpt(-1,-1)}}
```

以邮箱 local part 注入为例（入口细节见既有"邮箱 local part 注入 Twig"卡）：

```http
POST /subscribe HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

email="{{'/etc/passwd'|file_excerpt(-1,-1)}}"@x.com
```

说明：原文在目标邮件正文中收到 /etc/passwd 全文（含 flag 行），确认该过滤器可用；未在本机复跑，仅限授权测试。

## 变体与关联

- 变体：`line`/`srcContext` 取其它值读取指定行区间；路径可用字符串拼接/变量构造绕过关键字过滤。
- 变体：Symfony twig-bridge 还有 `file_link`、`file_relative`、`yaml_dump`、`format_file` 等过滤器，可能在特定版本暴露其它读取/信息泄露面（原文未展开，使用前按版本核对）。
- 关联：既有"邮箱 local part 注入 Twig"卡（入口）；Twig map/filter 回调 RCE 卡（同环境下的 RCE 路线）；原文提到"若有文件上传可结合 phar 反序列化 RCE"仅为作者推测，未验证，不作为本卡步骤。
- 边界：严格 SandboxedEnvironment 可禁用 `file_excerpt`；目标文件不可读或 `open_basedir` 限制时失败；无回显渠道时需改用带外方式。

## 检测与防御

- 检测：模板输入出现 `file_excerpt`、`highlight_file`、`srcContext`、`/etc/passwd`、`.env` 等特征；渲染结果/邮件正文中出现文件内容。
- 防御：不渲染用户可控模板源码；启用 Twig SandboxedEnvironment 白名单并移除 `file_excerpt` 等危险过滤器；`open_basedir` 限制 PHP 可读目录；敏感文件权限最小化；订阅/通知类功能把用户输入作为模板变量而非源码。
