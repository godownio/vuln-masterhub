---
id: web-generic-xss-catfish-comment-filterjs-while-gate-unquoted-handler-stored
title: Catfish CMS 评论存储型 XSS：filterJs 的 while 门控只查 script/style/iframe/frame/onclick 五关键字且事件正则强制引号，无引号 onerror 或未被门控的 onmouseover 绕过
type: scenario
domain: web
path: web/generic/xss
technique: catfish-comment-filterjs-while-gate-unquoted-event-handler-stored-xss
tags:
- php
- catfish
- cms
- xss
- stored
- filter-bypass
- event-handler
- unquoted-attribute
- thinkphp
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
affected_versions: V 4.7.21（原文标题与系统信息标注的版本，文中称最新版本）
verification:
  verified_by: verifier-V1465
  verified_at: '2026-12-21T09:04:09+08:00'
  notes: 已对照原文与 4 张截图核对：pinglun() 调 filterJs() 入库、while 门控仅查 5 个子串、事件正则强制引号、两条 payload 及文章页/后台触发截图均与原文一致；affected_versions 依据原文标题与后台系统信息截图（系统版本/最新版本 V 4.7.21）；dedup 唯一 related 为另一 CMS 留言板冷门事件黑名单缺口，非同链，判 new 成立
url: /docs/web/generic/xss/web-generic-xss-catfish-comment-filterjs-while-gate-unquoted-handler-stored/
draft: false
kb_aliases:
- Catfish CMS 存储型 XSS
- filterJs 绕过
- 评论存储型 XSS
- while 门控黑名单绕过
- 无引号 onerror 绕过
- onmouseover 门控外事件
---

## 一句话结论

Catfish CMS（ThinkPHP）文章评论接口 `Index::pinglun()` 把 `pinglun` 参数经 `filterJs()` 过滤后写入 `comments` 表，并在文章页/后台评论管理原样输出形成存储型 XSS；`filterJs()` 的 `while` 门控只在输入含 `<script`/`<style`/`<iframe`/`<frame`/`onclick` 五个子串时才执行 `preg_replace`，且事件属性正则要求等号后必须带引号——用 `<img src=x onerror=alert(1)>`（无引号事件，双重漏过）或 `<p onmouseover="javascript:alert(1);">M</p>`（带引号但不在门控内，循环不执行）即可绕过。

## 原理

- **入口**：`application/index/controller/Index.php::pinglun()` 中 `'content' => $this->filterJs(Request::instance()->post('pinglun'))`，随后 `Db::name('comments')->insert($data)`；登录用户即可评论，评论入库后在文章页（「网友评论」）与后台评论管理输出。
- **filterJs 过滤函数（原文）**：
  ```php
  protected function filterJs($str)
  {
      while(stripos($str,'<script') !== false || stripos($str,'<style') !== false || stripos($str,'<iframe') !== false || stripos($str,'<frame') !== false || stripos($str,'onclick') !== false)
      {
          $str = preg_replace(['/<script[\s\S]*?<\/script[\s]*>/i','/<style[\s\S]*?<\/style[\s]*>/i','/<iframe[\s\S]*?[<\/iframe|\/][\s]*>/i','/<frame[\s\S]*?[<\/frame|\/][\s]*>/i','/on[A-Za-z]+[\s]*=[\s]*[\'|"][\s\S]*?[\'|"]/i'],'',$str);
      }
      return $str;
  }
  ```
- **缺陷 1——while 门控过窄**：整个清洗循环只有在输入命中 5 个门控子串（`<script`、`<style`、`<iframe`、`<frame`、`onclick`，`stripos` 不区分大小写）之一时才执行。不含这些子串的 payload（如 `onmouseover`、`onerror`）会让 `preg_replace` 根本不运行，哪怕事件属性带引号也能原样返回：`<p onmouseover="javascript:alert(1);">M</p>`。
- **缺陷 2——事件正则强制引号**：即使进入循环，`/on[A-Za-z]+[\s]*=[\s]*[\'|"][\s\S]*?[\'|"]/i` 要求 `onXxx=` 后紧跟单/双引号。HTML 属性值允许不加引号（值内无空格、引号、`=`、`<`、`>`、反引号即可），`onerror=alert(1)` 中不存在「`on…="`」序列，正则匹配不到、片段不被替换，浏览器仍把它解析为事件处理器。
- **为什么成立**：过滤在字符串层用「门控子串 + 固定书写形式正则」做黑名单，浏览器在 HTML 分词层解析；事件属性既有引号可选的多写法，又有门控清单之外的大量事件名，两层理解不一致即被绕过。
- **输出即触发**：`content` 未做 HTML 实体编码直接入库并被文章页/后台渲染，形成存储型 XSS（原文在文章页与管理员后台均触发 alert 弹窗）。

## 触发条件

- 目标为 Catfish CMS V 4.7.21（原文实测版本）且评论功能可用、攻击者能注册/登录普通账号。
- 评论内容经 `filterJs()` 后入库并在文章页「网友评论」或后台评论列表原样输出（无输出编码）。
- 页面允许内联事件处理器（无 CSP 禁止 inline）。
- 管理员会查看评论（后台评论管理）或访客浏览文章以触发。

## 利用步骤

1. 注册并登录普通用户，进入任意文章页，在「我要评论」框中填入正常内容。
2. 抓包 `POST /cat/index/Index/pinglun`，把 `pinglun` 改为 payload：`<img src=x onerror=alert(1)>`（无引号 onerror）或 `<p onmouseover="javascript:alert(1);">M</p>`（门控外事件）。
3. 提交后评论（经 filterJs）入库；重新浏览该文章页，或管理员登录后台进入评论管理时，即可触发弹窗。
4. 将 alert 换成窃取 Cookie / 后台操作脚本完成进一步利用。

## PoC

```http
POST /cat/index/Index/pinglun HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
X-Requested-With: XMLHttpRequest
Referer: http://<target>/cat/article/2.html

id=2&pinglun=<img src=x onerror=alert(1)>
```

```html
<!-- payload 1：无引号事件值 → 不在门控子串内，也不满足正则的引号要求 -->
<img src=x onerror=alert(1)>

<!-- payload 2：带引号但不在 while 门控的 5 个子串内 → preg_replace 不执行 -->
<p onmouseover="javascript:alert(1);">M</p>
```

```text
原文验证：登录用户评论 → 抓包改 pinglun → 浏览文章页弹出 alert 1；
管理员登录后台（评论管理）同样弹出 alert 1（原文截图）
```

## 变体与关联

- 关联：[[web-generic-xss-on-handler-regex-unquoted-attr-bypass]]（事件属性正则只匹配「带引号值」→ 无引号 onmouseover 绕过；本卡是 CMS 评论场景，除引号正则外还有 while 门控只查 5 个子串这一缺陷）。
- 关联：[[web-generic-xss-quote-filter-backtick-unquoted-attr]]（引号过滤时改用无引号属性/反引号）。
- 关联：[[web-generic-xss-catfish-catfishajax-return-referer-check-reflected]]（同 CMS 的反射型 XSS：catfishajax return 参数）。
- 关联：[[web-generic-xss-xhcms-comment-nickname-stored]]（另一 CMS 评论处存储型 XSS）。
- 变体：门控用 `stripos` 不区分大小写，`<ScRiPt` 等照样进门控；进入循环后还可试 `onerror =alert(1)`（`=` 两侧空白）但值仍须带引号才能被正则匹配删除；未能进门控时任意事件属性（含 `onmouseover="..."`）均可存活。
- 边界：若站点在输出端做了 HTML 编码或部署了 CSP 禁 inline，则本条失效。

## 检测与防御

- 检测：评论/表单输入中出现 `on\w+=` 事件属性、`javascript:` 伪协议、无引号属性值；代码审计中凡 `while(stripos(...)<script|style|iframe|frame|onclick...)` 之类「门控+正则黑名单」的清洗函数均可绕过。
- 防御：输出端按 HTML 上下文编码（`htmlspecialchars(..., ENT_QUOTES)`）；富文本使用 HTML 解析器 + 白名单 sanitizer（如 HTMLPurifier）；CSP 禁止 inline 事件处理器。
- 防御（针对 filterJs 实现）：不要用子串门控决定是否过滤，也不要用限定引号/固定书写形式的正则黑名单；应基于 HTML 解析做标签/属性白名单。
