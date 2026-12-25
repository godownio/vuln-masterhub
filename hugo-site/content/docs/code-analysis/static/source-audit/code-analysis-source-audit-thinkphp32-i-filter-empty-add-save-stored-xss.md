---
id: code-analysis-source-audit-thinkphp32-i-filter-empty-add-save-stored-xss
title: ThinkPHP 3.2 存储型 XSS 审计：I() 第三参数 filter 传空或非转义函数（或直接读 $_GET/$_POST/$_REQUEST）绕过默认 htmlspecialchars，数据进 Model add()/save() 落库后未转义回显
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: thinkphp32-i-filter-empty-add-save-stored-xss
tags:
- php
- thinkphp
- xss
- stored-xss
- code-audit
- source-audit
- input-filter
- default-filter
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1510
  verified_at: '2026-12-22T06:43:20+08:00'
  notes: 已对照原文核对：I() 第三参数为空串或非转义函数名、直接读超全局变量、带入 add()/save() 的 XSS 审计要点与原文一致；DEFAULT_FILTER 与 add/save 不转义 HTML 属框架通识补充；原文该节无 PoC，卡片已注明；49 张外链图未本地化，卡片不依赖图内独有细节
url: /docs/code-analysis/static/source-audit/code-analysis-source-audit-thinkphp32-i-filter-empty-add-save-stored-xss/
draft: false
kb_aliases:
- ThinkPHP I() 过滤绕过 XSS
- I() 第三参数 空
- ThinkPHP add/save XSS
- TP3 存储型 XSS 审计
- DEFAULT_FILTER 绕过
- 超级全局变量 XSS
---

## 一句话结论

审计 ThinkPHP 3.2 应用的存储型 XSS 时，重点找两类取值：`I('post.xxx','','')`（第三个 filter 参数传空串）或 `I('post.xxx','','xxxx')`（第三个参数传了不做 HTML 转义的函数），以及直接用 `$_GET['xxx']`/`$_POST['XX']`/`$_REQUEST['XXX']`；这些值没有走框架默认的 `DEFAULT_FILTER`（如 htmlspecialchars），再被带入模型的 `add()`/`save()` 写库，若展示页未转义输出即形成存储型 XSS。

## 原理

- **I() 的第三个参数是过滤器**：ThinkPHP 3.2 的 `I($name,$default='',$filter=null,$datas=null)` 负责取请求值、类型转换和过滤。`$filter` 不传（`null`）时使用配置 `DEFAULT_FILTER`（ThinkPHP 默认 `htmlspecialchars`，把 `< > & " '` 转 HTML 实体）；当调用方显式传 `$filter=''`（空串）时，过滤分支因空值不执行，取值原样返回；传入自定义函数名时按 `call_user_func($filter,$value)` 处理，是否转义 HTML 取决于那个函数（如传 `trim` 等就挡不住 XSS）。原文正是据此把 `I('post.xxx','','')`、`I('get.xxx','','')`、`I('request.xxxx','','')` 与 `I('post.xxx','','xxxx')` 等列为“可以尝试进行 Xss”的写法。
- **直接读超全局变量绕开 I()**：`$_GET['xxx']`、`$_POST['XX']`、`$_REQUEST['XXX']` 不经过 I()，自然没有 `DEFAULT_FILTER` 的转义，原样进入业务。
- **add()/save() 只防 SQL 不防 XSS**：Model 的 `add()`/`save()` 把数据写入数据库时做的是 SQL 层转义/参数绑定，不会编码 HTML 字符；`<script>`、事件属性等原样落库。之后前台或后台列表模板直接输出（ThinkPHP 模板普通 `{$var}` 输出默认不做 HTML 实体编码），浏览器把它当标签执行——即存储型 XSS。
- **审计价值**：原文称“关于过滤 Xss TP 做的满好的，基本上我们只能通过变量来判断是否可以 Xss”，所以先用 I() 过滤参数和超全局变量的写法 grep 收敛，再回溯是否进入 `add()`/`save()` 及输出点，比通读模板高效。
- **前提细节**：若站点在 `conf/config.php` 中把 `DEFAULT_FILTER` 清空或改成不转义的函数，则所有 `I()` 取值都会失去 XSS 过滤；若 I() 第三参数为 `null` 且默认过滤器保留，或开发者传了 `'htmlspecialchars'`，则该点不成立。

## 触发条件

- 目标为 ThinkPHP 3.2.x 应用（原文分析版本为 3.2.3）。
- 业务代码通过 `I()` 时第三个参数为空串，或传入了不做 HTML 转义的函数；或者直接读取 `$_GET/$_POST/$_REQUEST`。
- 这些可控值进入 `add()`/`save()` 等写库操作，且未再经过其他 HTML 过滤。
- 存在页面（前台详情或后台列表）把该字段未转义地输出到 HTML。

## 利用步骤

1. 全项目搜索取值形态（原文所列）：
   - `I('post.xxx','','')`、`I('get.xxx','','')`、`I('request.xxxx','','')`；
   - `I('post.xxx','','xxxx')` 这类第三个参数为具体函数名的写法——查看该函数是否做 HTML 转义；
   - `$_GET['xxx']`、`$_POST['XX']`、`$_REQUEST['XXX']`。
2. 追踪这些变量是否被传入模型的 `add()` 或 `save()`（写入数据库）。
3. 找到对应的展示页面（后台列表/前台详情），确认模板直接输出（`{$field}`）而不是 `htmlspecialchars` 等。
4. 向可控字段提交 `<script>` 或事件属性 payload，访问展示页验证；结合 CSRF/管理员正常访问路径触发。

## PoC

无 PoC（原文该节为“小技巧找储蓄Xss”，仅有以上写法清单与截图说明，配图未随文本地化，未给出请求与回显）。最小验证思路：按上述 grep 定位 sink 后，向落入 `add()/save()` 的字段提交 HTML/JS payload 并访问展示页。

## 变体与关联

- ThinkPHP 5 的同类审计：`input('post.')` 整包入库 + `save()` 无验证规则，见 [[web-generic-xss-thinkphp-model-save-empty-validate-stored]]；`input('put.')` 整包 insert，见 [[web-generic-xss-thinkphp-api-put-whole-array-insert-stored-guestbook]]。
- 同一 `I()` 函数用于 SQL 注入审计的另一侧面（修饰符 `/d` 强转、`where()` 双形态），见 [[code-analysis-source-audit-thinkphp-i-modifier-where-escape]]。
- 变体：`DEFAULT_FILTER` 被改空/改弱时，所有 `I()` 取值都会失去转义；`I('xxx/a')` 等类型转换不改变 HTML 转义的有无。
- 边界：输出侧统一 `htmlspecialchars`/`{$var|htmlspecialchars}` 转义、富文本白名单过滤、或 I() 默认过滤保留时，该链不成立。

## 检测与防御

- 审计/检测：全局搜 `I(` 的第三次参数是否为空或被换成了非转义函数；搜 `\$(GET|POST|REQUEST)\s*\[` 与 `->add(|->save(` 的组合；检查 `conf/config.php` 与 `convention.php` 的 `DEFAULT_FILTER`。
- 防御：`I()` 统一显式传 `'htmlspecialchars'`（或按需使用带类型修饰符的写法）且不要传空；避免直接读超全局变量；模板输出统一 `{$var|htmlspecialchars}` 或 `htmlspecialchars()`；富文本用白名单 sanitizer；后台表单加 CSRF 校验。
