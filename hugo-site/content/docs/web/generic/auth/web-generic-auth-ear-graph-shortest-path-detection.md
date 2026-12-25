---
id: web-generic-auth-ear-graph-shortest-path-detection
title: EAR（execution after redirection）黑盒检测：Scrapy 层级爬虫构建 Web URL 图谱 + Neo4j 最短路径判断未授权可达后台页
type: scenario
domain: web
path: web/generic/auth
technique: ear-vuln-web-graph-shortest-path-detection
tags:
- ear
- auth-bypass
- redirect
- missing-exit
- neo4j
- scrapy
- graph
- detection
- blackbox
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1328
  verified_at: '2026-12-16T17:57:42+08:00'
  notes: 已对照原文核对（content.md 全文 + 6 张图：缺 exit 的 PHP 源码、Burp Repeater 响应开头 window.location.href='?c=login' 后紧跟 Admin 页面、Neo4j 图谱含 url/param 节点、shortestpath 路径图、返回 URL 节点 JSON）：EAR 原理、Scrapy parse 层级爬取与表单三元组代码、Neo4j next/param 关系、cypher shortestpath 语句及 ?c=admin 入口前提均与原文一致；原文无 CVE、无受影响版本，未设 affected_versions。dedup top 为自身 duplicate，其余（scrapy-redis pickle、phply/tabby+Neo4j SAST、SecretScraper）均 new 非同链，保留合理。skipped 两条（漏洞本体与后记双爬虫设想）并入本卡合理。
url: /docs/web/generic/auth/web-generic-auth-ear-graph-shortest-path-detection/
draft: false
kb_aliases:
- EAR漏洞
- execution after redirection
- 执行重定向后逻辑漏洞
- Web 内路径图谱
- Neo4j 最短路径检测越权
- Scrapy 层级爬虫图谱
---

## 一句话结论

EAR（execution after redirection，执行重定向后逻辑漏洞）指鉴权失败时只做了 `header('Location: ...')` 或前端 `location.href` 跳转、却没 `exit/die/return` 终止脚本，跳转之后的代码与页面仍继续执行/回显——后台鉴权场景下会泄露后台页面源码并允许无限调用后台功能（形似纵向越权）；原文提出的黑盒检测思路是：用 Scrapy 按“父页面→子链接”建层级 Web URL 图谱（url 节点 + next 关系、表单参数作 param 关系）存入 Neo4j，再查从入口到敏感后台 URL 的最短路径，若路径经过后台首页（登录入口被写成 `?c=admin` 等可被爬到的页面），即判定存在 EAR/未授权后台可达。

## 原理

- **EAR = execution after redirection**。审计视角：关键操作的鉴权失败分支只用 header 跳转或页面 JS 提示跳转，没有 `exit/die/return`，服务端继续把后续代码跑完、响应也给出来。
- 典型 PHP 片段（原文示例）：
  - `if(!isset($_SESSION['username'])) header("Location: index.php");` 之后仍继续 `if (isset($_POST['book_name'])) ... mysql_query(...)` 等——没有 username 也能执行后续逻辑。
  - `check_login()` 里 `echo "<script>window.location.href = '?c=login'</script>"` 后没有 exit。
- 通用业务场景：后台统一鉴权（未登录只跳登录页）、安装锁判断（已安装只跳提示页，于是可重装）。
- 危害（原文）：1) 泄露后台页面源码（跳转提示之后响应里仍跟着整个后台 HTML/接口参数）；2) 无限制调用后台功能——统一鉴权接口没 exit 时，爬虫可把所有后台页面爬出来。
- **图谱检测**：Scrapy 递归爬取时记录父子层级，把每页抽出的链接与表单参数入库；Neo4j 中以 url 为节点、“next” 关系表示爬取上下级（另有 param 关系存表单参数）。对每个敏感后台 URL 求入口(root)→该 URL 的最短路径；若路径经过后台首页，说明该后台页面能从未授权入口爬达 → EAR 或纵向越权。
- **关键前提（原文反思）**：后台登录入口写的是 `?c=admin` 而不是 `?c=login`，爬虫能遍历到后台首页并从其回显内容二次遍历出后台功能链接——若入口只是登录界面，爬虫到不了后台界面，黑盒也就发现不了。

## 触发条件

- Web 应用（典型 PHP）的鉴权/安装锁分支缺 `exit/die/return`，跳转不阻断后续执行。
- 存在可直接从首页经链接/表单到达的后台页面或敏感接口 URL（黑盒可爬到）。
- 图谱检测需要：能无鉴权遍历到后台链接；已配置敏感 URL 终点列表。

## 利用步骤

（黑盒检测流程）

1. 改写 Scrapy 爬虫：解析每页 `//a/@href` 与 `//form`（action、method、input 的 name/value 组成 `[action, param_type, result]` 三元组），对同域链接 `urljoin` 去重（去掉 `#` 片段）后 `yield Request` 递归；每次递归把「当前 url → 子 url」及表单三元组写进 item 入库。
2. Neo4j：url 为节点；“next” 关系记录爬取层级（父→子）；“param” 关系存表单参数（用于精确攻击路径）。
3. 对候选后台 URL p2（如 `index.php?c=admin&a=save_content`）跑最短路径查询：

   ```cypher
   MATCH (p1:url {name:'http://127.0.0.1/101html/index.php'}),
         (p2:url {name:'http://127.0.0.1/101html/index.php?c=admin&a=save_content'}),
         p=shortestpath((p1)-[*..10]-(p2))
   RETURN nodes(p)
   ```

4. 观察返回的节点 name 序列是否经过后台首页（`index.php?c=admin`）；经过即判定 EAR/未授权可达。
5. 验证：Burp 直接 GET 后台 URL，响应开头是 `window.location.href='?c=login'` 之类跳转脚本，后面紧接后台 HTML（`<title>Admin</title>` 等）；结合带登录/不带登录两套爬虫结果对比交叉验证。

## PoC

原文 Scrapy 解析核心（抽链接 + 表单、递归 yield）：

```python
def parse(self, response):
    url_list = response.xpath('//a/@href').extract()
    form_list = response.xpath('//form').extract()
    url_result, form_result = [], []
    for form in form_list:
        form_selector = Selector(text=form)
        action = form_selector.xpath('//form/@action').extract()[0]
        if urlparse.urlparse(action).netloc == '':
            action = urlparse.urljoin(self.root_url, action)
        param_type = form_selector.xpath('//form/@method').extract()[0]
        param_list = form_selector.xpath('//input').extract()
        result = {}
        for param in param_list:
            param_selector = Selector(text=param)
            name = param_selector.xpath('//input/@name').extract()
            value = param_selector.xpath('//input/@value').extract()
            if name:
                result[name[0]] = value[0] if value else ''
        form_three = [action, param_type, result]
        if self.form_include(self.form_set, form_three):
            self.form_set.append(form_three)
            form_result.append(form_three)
    for url in url_list:
        url_add = urlparse.urljoin(response.url, url)
        if '#' in url_add:
            url_add = url_add[:url_add.find('#')]
        if urlparse.urlparse(url_add).netloc == self.status_root.netloc and url_add not in UrlSpider.url_set:
            self.url_set.add(url_add)
            url_result.append(url_add)
            yield scrapy.http.Request(url_add, callback=self.parse, dont_filter=True)
    item = NgItem()
    item['url'] = response.url
    item['form'] = form_result
    item['name'] = url_result
    yield item
```

```cypher
MATCH (p1:url {name:'http://127.0.0.1/101html/index.php'}),
      (p2:url {name:'http://127.0.0.1/101html/index.php?c=admin&a=save_content'}),
      p=shortestpath((p1)-[*..10]-(p2))
RETURN nodes(p)
```

Burp 验证（原文截图）：`GET /101html/?c=admin` → 200，响应开头是 `<script>window.location.href='?c=login'</script>`，紧接着 `<html>…<title>Admin</title>…` 后台页面内容。

## 变体与关联

- 漏洞本体（缺 exit 的鉴权跳转）已有多张实例卡，本卡只聚焦该类漏洞的**图谱化黑盒检测**：
  - `web-generic-auth-bosscms-admin-init-header-no-exit`（BossCMS admin::init 未登录仅 header 跳转不 exit）
  - `web-generic-auth-cms-reinstall-install-lock-check-patterns`（安装锁判断 header 未 exit 等四类缺陷）、`web-php-missing-exit-installer-lock-reinstall`
  - `web-generic-file-upload-login-check-no-return-unauth-jsp-upload`、`web-php-rce-extract-assert-missing-exit`
- 变体（原文后记）：双爬虫交叉验证——一个从首页无登录爬、一个从后台登录页带登录爬，页面重合→判 EAR/纵向越权；WordPress 测试中后台爬虫也会爬到前台导致误判，需按“路径是否经过特定节点”判断。
- 关联：`web-generic-auth-dangerous-operation-before-auth-check-unauth-delete`（危险操作在鉴权之前执行）、`defense-forensics-access-log-ip-url-graph-neo4j-cypher-trace`（Neo4j 图查询取证）。

## 检测与防御

- 防御（修复）：鉴权失败跳转后必须 `exit/die/return` 终止；统一鉴权中间件拦截并中断后续执行；跳转只做提示，由框架终止请求。
- 检测：爬取 URL 图谱 + 最短路径查询敏感后台 URL 是否从未授权入口可达且路径经后台首页；响应同时出现“跳转脚本 + 正常页面 HTML”；无登录/有登录两次爬取结果对比出现重合页面。
- 边界：图谱检测属黑盒启发式——需先配置终点 URL、依赖爬虫可达性（入口不能被登录页截断）；前后台互相可达的站点会误判，需按路径是否经过特定节点判定。
