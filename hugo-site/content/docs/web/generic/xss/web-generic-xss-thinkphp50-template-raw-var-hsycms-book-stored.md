---
id: web-generic-xss-thinkphp50-template-raw-var-hsycms-book-stored
title: ThinkPHP5.0 模板变量原样输出（5.1 才 htmlentities）+ 前台留言整包入库：Hsycms sendemail 留言 → 后台 book 列表未过滤存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: thinkphp50-template-raw-output-guestbook-stored-xss
tags:
- php
- thinkphp
- xss
- stored-xss
- template
- code-audit
- cms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1293
  verified_at: '2026-12-15T06:40:13+08:00'
  notes: 已对照原文及图07-11核对：sendemail 整包入库→后台 book.html 原样输出、ThinkPHP5.0 vs 5.1 htmlentities 差异、前台 <script>alert('1')</script> 后台弹窗均一致；force append 合理；path web/generic/xss、domain=web；无赛事名。
url: /docs/web/generic/xss/web-generic-xss-thinkphp50-template-raw-var-hsycms-book-stored/
draft: false
kb_aliases:
- Hsycms 存储型 XSS
- ThinkPHP5.0 模板 XSS
- ThinkPHP 模板变量原样输出
- 5.1 htmlentities
- 留言存储 XSS
- sendemail 留言 XSS
- 模板 v.content 未转义
---

## 一句话结论

Hsycms V2.0（ThinkPHP 5.0）前台 `Show::sendemail()` 把 `input("post.")` 的表单数据整包 `db('book')->insert($data)` 写入留言表，后台 `hsycms/controller/Site.php::book()` 取出列表 assign 给模板 `app/hsycms/view/site/book.html`，模板里 `{$v.title}`/`{$v.name}`/`{$v.content}` 等变量直接输出；ThinkPHP 5.0 的模板变量输出编译成 `<?php echo($name);?>`（5.1 起才包 `htmlentities`），控制器与模板都不做过滤 → 前台留言内容打 `<script>` 在管理员后台留言列表触发存储型 XSS。

## 原理

- **写入口**：`app/index/controller/Show.php::sendemail()`：
  ```php
  if($_POST){
      $data = input("post.");
      $data['datetime'] = time();
      ...
      if($data){ $res = db('book')->insert($data); ... return json(['code'=>'1','msg'=>'留言成功']); }
  }
  ```
  整个 POST 数组原样入库，未过滤、未按字段白名单（留言字段含 name/title?/email/content 等，原文字段可见 `{$v.title}`, `{$v.name}`, `{$v.email}`, `{$v.content}`）。
- **读出口**：后台 `app/hsycms/controller/Site.php::book()` 做 `$list = db('book')->order("id desc")->paginate(10); $this->assign("list",$list); return $this->fetch();`；模板 `app/hsycms/view/site/book.html` 用 `{volist name="list" id="v"}` 循环，`<td>{$v.name}</td>`、`<td>{$v.content}</td>` 等原样输出。
- **ThinkPHP 5.0 与 5.1 模板输出的差别**：5.0 的 `{$name}` 编译为 `<?php echo($name);?>`（原样刷出）；5.1 起编译器变成 `<?php echo htmlentities($name);?>`（默认转义）。所以同样是没过滤的留言字段，在 5.0 站上就是 XSS；5.1 站上会被 htmlentities 挡掉（除非用 `{$name|raw}` 等原始输出）。
- **利用面**：留言是未登录的前台接口，攻击者可批量投毒；管理员在后台打开留言管理（book 列表）即被弹，是典型的"前台→后台"存储型 XSS 链。

## 触发条件

- 目标为 Hsycms V2.0 或其它 ThinkPHP 5.0 的 CMS（模板变量默认不转义）。
- 前台留言/联系表单接口（Show::sendemail 或类似）把 POST 数据直接入库，不做 HTML 过滤。
- 后台有页面原样输出这些字段（本例 book 列表）。
- 管理员会访问该后台页面。

## 利用步骤

1. 打开前台"联系我们"留言表单（原文示例如 Contact us 页），填入 name、email 等，内容里放 `<script>alert('1')</script>` 提交（`input("post.")` 整包入库）。
2. 后台管理员打开留言管理（`hsycms/site/book` 列表页），`{volist}` 输出 `{$v.content}` 时脚本执行（原文截图弹窗 `1`）。
3. 实战可换为窃取 cookie/后台 CSRF 的后台管理接口调用 payload。

## PoC

```html
<!-- 前台留言表单 content 字段 -->
<script>alert('1')</script>
```

```php
// 编译差异：ThinkPHP 5.0 模板编译结果
<?php echo($v['content']); ?>          // 5.0：原样输出 → XSS
<?php echo htmlentities($v['content']); ?> // 5.1：转义 → 不触发
```

## 变体与关联

- 同一根源的 ThinkPHP 5.0 模板 XSS：任何未转义输出的用户可控字段（title/name/content）；ThinkPHP 5.1 需 `{$var|raw}` 或关闭自动转义才成立。
- 同目录相关卡：ThinkPHP5 留言 PUT 整包入库 XSS、ThinkPHP5 CMS 后台字段部分 htmlspecialchars XSS、Model::save 任意字段 XSS 等。
- 关联攻击链：留言者 email 等字段也可能进入后台其它功能，可结合该站其它存储 XSS/CSRF。

## 检测与防御

- 模板输出统一转义（ThinkPHP 5.1+ 默认 htmlentities；5.0 需在模板用 `{$v.content|htmlentities}` 等），或入库前 `htmlspecialchars`/富文本白名单。
- 留言接口做字段白名单与输入长度限制。
- 后台 cookie 加 HttpOnly、加 CSRF token；对管理员后台的留言查看页输出做 CSP。
- 代码审计：搜索模板 `{$v.` 变量与未过滤的 `input("post.")` 入库点。
