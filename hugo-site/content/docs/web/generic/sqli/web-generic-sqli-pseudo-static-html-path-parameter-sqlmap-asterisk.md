---
id: web-generic-sqli-pseudo-static-html-path-parameter-sqlmap-asterisk
title: 伪静态 .html 路径参数注入：sqlmap 用 * 标记注入点拿到后台管理员凭据
type: scenario
domain: web
path: web/generic/sqli
technique: pseudo-static-path-parameter-sqli-sqlmap-asterisk
tags:
- sqli
- sqlmap
- pseudo-static
- url-rewrite
- path-parameter
- php
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V957
  verified_at: '2026-11-18T06:25:25+08:00'
  notes: 已对照原文与22图核对：伪静态.html路径需*标记(sqlmap -u ...zjry*.html)、dump管理员凭据与自定义后台地址均为原文明确结果；图08后台登录页、图07静态html站点与文章描述一致；原文未给出注入参数类型/具体payload，confidence=medium恰当；无版本区间
url: /docs/web/generic/sqli/web-generic-sqli-pseudo-static-html-path-parameter-sqlmap-asterisk/
draft: false
kb_aliases:
- 伪静态注入
- .html 页面 SQL 注入
- sqlmap 星号标记
- sqlmap 指定注入点
- URL 重写参数注入
---

## 一句话结论

站点开启 URL 重写后，动态页面的参数被藏在 `.html` 路径段里（形如 `/help/fram/xxx/zjry.html`），sqlmap 默认只解析 query 参数、识别不到注入点；在 URL 中疑似参数的位置插入 `*`（如 `zjry*.html`）强制 sqlmap 对该位置做注入测试，即可打通并 dump 出后台管理员账号密码与自定义后台地址。

## 原理

- **伪静态把参数移出 query**：Apache/Nginx/ThinkPHP 等通过 rewrite 把 `/index.php?m=help&a=fram&id=1` 重写成 `/help/fram/1.html` 之类路径。参数值成为路径段的一部分，页面是 `.html` 结尾，肉眼像静态页，常规扫描器与 sqlmap 默认的 `?k=v` 解析都拿不到参数名。
- **`*` 的作用**：sqlmap 支持在 URL、POST body、Cookie、Header 中用 `*` 显式标注 injection point。被标记位置的内容（包括路径段）会被替换成 payload 反复测试，sqlmap 不再依赖参数名解析，从而覆盖伪静态路径中的注入。
- **为什么常被漏掉**：目录扫描与指纹阶段容易把 `.html` 当作静态资源忽略；自动化扫描器不解析路径参数；站点后台路径自定义后扫描器也扫不到，需要先从注入结果或配置泄露中拿后台地址。
- **本案例路径**：目录扫描只拿到 ThinkPHP/phpstudy 指纹与若干目录，尝试 ThinkPHP/phpstudy 公开漏洞无进展、上传点被白名单与 `.htaccess` 限制；回头测试站点功能时发现 `.html` 动态页，用 `*` 标记后 sqlmap 注入成功，dump 出管理员凭据，登录进自定义后台，后续在后台文件管理下载源码包继续审计。

## 触发条件

- 目标存在基于路径段传参的伪静态页面，且该参数进入 SQL 查询（数字型/字符型均可）。
- 参数位置无法通过正常的 `?a=b` 观察到；页面响应随路径段变化（不同 id 返回不同内容）可作为注入点候选的判据。
- 目标无针对路径段的严格 WAF 或参数化查询。

## 利用步骤

1. 浏览站点功能页，找出响应随路径变化的 `.html` 页面（如详情页、列表页 `zjry` 之类业务路径）。
2. 对比不同路径值的响应差异，确认参数存在（报错、内容变化、长度差异）。
3. 在疑似参数处插入 `*`，例如 `http://target/help/fram/xxx/zjry*.html`，让 sqlmap 从该点开始测试：
   `sqlmap -u "http://target/help/fram/xxx/zjry*.html" --batch --dbs`
4. 依次枚举库、表，定位管理员表并 dump 账号密码（哈希可再跑 `--passwords` 或离线破解）。
5. 结合 dump 出的配置/字段或源码泄露确定自定义后台登录地址，用管理员凭据登录后台。

## PoC

```text
# 伪静态页面，参数在路径段里；直接在 URL 中用 * 指定注入点
sqlmap -u "http://target/help/fram/xxx/zjry*.html" --batch --dbs

# 定位到库后枚举并导出管理员表
sqlmap -u "http://target/help/fram/xxx/zjry*.html" --batch -D <db> --tables
sqlmap -u "http://target/help/fram/xxx/zjry*.html" --batch -D <db> -T <admin_table> --dump
```

```text
# * 同样适用于其他参数位置（示例）
sqlmap -u "http://target/api/user/1*" --batch          # REST 路径参数
sqlmap -u "http://target/list?page=1" --data "id=1*"   # POST body
```

## 变体与关联

- **标记位置扩展**：`*` 可标在 URL 路径、`--data`、`--cookie`、自定义 Header；RESTful 风格 `/api/user/1` 的路径参数注入同理。
- **与普通注入的关系**：本质仍是 SQL 拼接注入，只是入口形态是路径参数；是否可注入、注入类型与普通页面一致（数字型/字符型/报错/盲注）。
- **关联**：本卡的后续利用是后台凭据 → 后台功能（文件管理）→ 源码审计；同文另有后台代码审计 getshell 场景卡。库内其他 sqlmap 使用技巧（如 error 路径泄露 + os-shell）可配合使用。
- **边界**：若 URL 重写做了严格类型校验（如仅允许字母数字）则注入不可达；纯静态缓存页无注入。

## 检测与防御

- **攻击侧噪声**：路径段中出现 SQL 关键字、引号、注释符、编码后的空格/等号，或同一路径短时间内大量变体请求。
- **防御**：对路径参数也使用参数化查询/预编译，不要因为是"伪静态"就放松校验；rewrite 规则限制参数格式（白名单字符与长度）；WAF 规则覆盖 URL 路径段而不仅是 query；后台路径不要只依赖"自定义地址"做安全边界，登录处加验证码、限速与二次认证。
- **审计侧**：审查路由/重写规则，列出所有进入 SQL 的路径变量；对 `.html` 结尾但有数据库查询的页面重点测试。
