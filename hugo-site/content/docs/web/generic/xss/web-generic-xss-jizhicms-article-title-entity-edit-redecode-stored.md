---
id: web-generic-xss-jizhicms-article-title-entity-edit-redecode-stored
title: 极致CMS 文章标题实体编码入库被后台编辑保存二次解码：editarticle 无参 frparam 原样回写，恢复 HTML 标签触发存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: entity-encoded-store-admin-edit-raw-writeback-stored-xss
tags:
- php
- cms
- jizhicms
- xss
- stored-xss
- encoding-bypass
- code-audit
- admin-panel
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1007
  verified_at: '2026-11-22T22:53:39+08:00'
  notes: 已对照原文与关键截图核对：前台 release 的 $w["title"]=$this->frparam("title",1)（img07），format_param case1 为 htmlspecialchars(trim($value),ENT_QUOTES)+addslashes（img09），后台 editarticle 的 $data=$this->frparam() 无参取原始数组（img11），MySQL 监控出现 UPDATE jz_article SET title="<details open ontoggle= confirm(document[`coo`+`kie`])>"（img10），后台列表显示未编码标题并弹框读取 PHPSESSID（img02/03），payload 与请求包、数据库二次解码结论均与原文一致。图片读 7/25 张（01/02/03/07/09/10/11），其余为 release/editarticle 源码与 SQLi 截图，正文及已读图已覆盖，按预算策略性略读。dedup_review 成立：现有 web-generic-xss-jizhicms-front-article-title-admin-layui-stored-xss 为前台标题未过滤直接入库、打开列表即触发；本卡为 release 已实体化、依赖管理员编辑原样保存经无参 frparam 二次解码，触发链与前提不同，可并列（--force 合理）。原文未点名厂商（jz_ 前缀/FrPHP 与极致CMS一致，卡内已注明）且无版本，未设 affected_versions。未执行任何 PoC
url: /docs/web/generic/xss/web-generic-xss-jizhicms-article-title-entity-edit-redecode-stored/
draft: false
kb_aliases:
- frparam 二次解码
- format_param 编码绕过
- editarticle 原文回写
- 实体编码入库后解码
- 极致CMS 编辑保存 XSS
- details ontoggle 存储型 XSS
- htmlspecialchars 白写
---

## 一句话结论

前台发布文章时 `release()` 用 `frparam('title',1)`（`format_param` 的 `htmlspecialchars`）把标题实体化后入库，看似防住 XSS；但后台编辑保存走 `editarticle()`，其中 `frparam()` 无参直接返回原始请求数组，把浏览器解码后的 `<details open ontoggle=...>` 原样 `UPDATE` 回数据库，等于把实体编码“洗掉”；管理员点开编辑并原样保存后，标题恢复为 HTML 标签，随后在后台页面渲染时触发存储型 XSS。

## 原理

- **两条写入路径策略不一致**：`FrPHP` 的 `frparam($str=null,$int=0,...)`：带字段名时 `return format_param($value,$int)`，`$int=1` 走 `htmlspecialchars(trim($value), ENT_QUOTES)`；而 `$str===null` 时直接 `return $this->_data`（整个原始请求数组，不做任何编码）。
  - 前台 `release()`：`$w['title'] = $this->frparam('title',1);` → 标题被实体化为 `&lt;details ...&gt;` 后写库（数据库中看到的是 `&lt;`/`&gt;`）。
  - 后台 `editarticle()`：`$data = $this->frparam();` → 拿到的是原始 POST 数组；后续 `UPDATE` 把 `title` 原值写回。
- **浏览器表单把实体解码回原字符**：管理员打开编辑页时，`&lt;details open ontoggle=...&gt;` 作为 input 的 value 被浏览器解码显示为 `<details open ontoggle=...>`；管理员“不做修改直接保存”，表单提交的就是原始 `<`/`>` 字符（URL 编码后的 `%3C...%3E`，服务端解码后仍是原字符）。
- **二次解码成立**：`editarticle()` 不再执行 `htmlspecialchars`，于是数据库里的实体编码被替换为真正的 HTML 标签——输入侧编码被另一条没编码的写路径抵消。
- **最终触发**：后台页面/列表把标题当 HTML 输出（layui 单元格等未编码渲染），`<details open ontoggle=...>` 在管理员会话中解析执行；`open` 属性使 `toggle` 事件在加载时自动触发，无需交互。payload 用 `document[\`coo\`+\`kie\`]` 拼接关键字，可绕过只匹配 `cookie` 等敏感词的过滤。
- **为什么容易漏审**：审计时看到入库前有 `htmlspecialchars` 往往认为输入侧已安全，但同一字段存在多个写入口（发布、编辑、审核、批量修改）时，只要有一个写入口未编码，实体编码即可被还原。

## 触发条件

- 目标为使用 FrPHP/`frparam`/`format_param` 的 PHP CMS（本例表前缀 `jz_`，与极致CMS一致；原文未点名厂商）。
- 攻击者可在前台注册并发布文章（投稿栏目允许）。
- 管理员会在后台打开该文章的编辑页并保存（即使不改任何内容）。
- 后台渲染标题的位置未做输出编码、或无 CSP 阻止内联事件。

## 利用步骤

1. 注册前台账号，进入发布文章页，在标题填入 payload（如 `<details open ontoggle= confirm(document[\`coo\`+\`kie\`])>`），提交 `POST /user/release.html`。
2. 确认数据库/返回中标题为实体编码形态（`&lt;details ...&gt;`），说明输入侧过滤生效但未阻断后续路径。
3. 等待管理员在后台打开该文章编辑页并直接保存；`POST /admin.php/Article/editarticle.html` 中的 `title` 是浏览器解码后的原始 `<details ...>` 字符。
4. 服务端 `editarticle()` 用无参 `frparam()` 取原始数组写库，数据库标题变为未编码的 HTML 标签（`UPDATE jz_article SET ... title='<details open ontoggle=...>'`）。
5. 管理员刷新/返回列表或编辑页时，标题被当 HTML 渲染，`ontoggle` 在管理员会话中执行；用弹框（如 `confirm(document.cookie)`）验证后可替换为窃取会话或代管理员操作的脚本。

## PoC

前台发布（payload 放在 `title`）：

```http
POST /user/release.html HTTP/1.1
Host: target
Cookie: PHPSESSID=<前台会员会话>
Content-Type: application/x-www-form-urlencoded

ajax=1&isshow=&molds=article&tid=2&title=%3Cdetails+open+ontoggle%3D+confirm(document%5B%60coo%60%2B%60kie%60%5D)%3E&keywords=&litpic=&description=123&body=%3Cp%3E123%3C%2Fp%3E
```

后台编辑保存（管理员打开编辑页后不改内容直接保存，浏览器提交解码后的原字符）：

```http
POST /admin.php/Article/editarticle.html HTTP/1.1
Host: target
Cookie: PHPSESSID=<管理员会话>
Content-Type: application/x-www-form-urlencoded

go=1&id=34&title=%3Cdetails+open+ontoggle%3D+confirm(document%5B%60coo%60%2B%60kie%60%5D)%3E&tid=2&seo_title=%3Cdetails+open+ontoggle%3D+confirm(document%5B%60coo%60%2B%60kie%60%5D)%3E&hits=0&keywords=&litpic=&file=&description=123&orders=0&tags=&isshow=0&addtime=2020-05-28+17%3A17%3A39&target=&ownurl=&body=%3Cp%3E123%3Cbr%2F%3E%3C%2Fp%3E
```

数据库中最终出现 `title='<details open ontoggle= confirm(...)>'`，后台页面渲染时弹框。

## 变体与关联

- **同字段多写入口**：编辑、审核、批量修改、API 更新等任一入口若使用无参 `frparam()` 或未编码写库，都可把实体编码还原；审计时按“字段 → 全部写入口”列矩阵，而不是只看前台发布。
- **编码顺序问题**：先 `htmlspecialchars` 再 `addslashes`、或前端一次编码后端再解码一次，都可能形成“编码被抵消”；同类思路参见 [[web-generic-xss-decode-order-html-url-js-svg-entity]]。
- **与同 CMS 的其他 XSS 卡对比**：[[web-generic-xss-jizhicms-front-article-title-admin-layui-stored-xss]] 是后台列表 layui 单元格直接渲染未编码标题；本卡关注的是“输入侧实体编码被编辑写入口二次解码”，触发需要管理员编辑并保存，最终渲染点可能相同但链路与前提不同。
- **payload 免关键字**：`document[\`coo\`+\`kie\`]` 用模板字符串拼接规避对 `cookie` 的敏感词匹配；同类字符串拼接绕过参见 [[web-generic-xss-srcdoc-html-entity-keyword-filter-bypass]]。

## 检测与防御

- **修复**：所有写入口统一走同一套编码策略；`frparam()` 无参时也应对每个字段执行 `format_param`，禁止原始数组直接进入 `add/update`；后台编辑保存前重新做 HTML 实体化或白名单过滤。
- **输出编码为准**：即使入库为实体编码，输出端仍应 `htmlspecialchars(..., ENT_QUOTES)`；layui 等前端模板用转义字段或 `templet` 内 escape，不能依赖输入侧。
- **加固**：会话 Cookie 加 HttpOnly/Secure/SameSite；后台加 CSP 禁止内联脚本与事件属性；管理员编辑/列表页避免直接渲染用户内容。
- **检测**：文章表标题中出现 `<details`、`ontoggle=`、`<script` 等原始标签；同一文章在 `release` 与 `editarticle` 请求中标题编码形态不一致；后台页面异常弹窗或外带请求。
