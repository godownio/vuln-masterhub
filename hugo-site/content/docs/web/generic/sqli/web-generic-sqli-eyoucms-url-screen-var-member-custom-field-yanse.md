---
id: web-generic-sqli-eyoucms-url-screen-var-member-custom-field-yanse
title: EyouCMS 前台会员投稿标记参数 ZXljbXM 解锁自定义字段控制器：yanse 等字段参数未过滤导致 SQL 注入
type: scenario
domain: web
path: web/generic/sqli
technique: eyoucms-url-screen-var-custom-field-sqli
tags:
- php
- sqli
- cms
- eyoucms
- hidden-param
- referer
- sqlmap
- mysql
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1235
  verified_at: '2026-12-14T08:30:25+08:00'
  notes: 已对照原文与全部6张图片核对；url_screen_var=ZXljbXM、Referer、yanse=1触发1064、sqlmap确认#1* URI布尔/时间盲注均与原文一致；原文未给出受影响版本仅说明最新版已修复
url: /docs/web/generic/sqli/web-generic-sqli-eyoucms-url-screen-var-member-custom-field-yanse/
draft: false
kb_aliases:
- EyouCMS SQL 注入
- url_screen_var
- ZXljbXM 参数
- yanse 注入
- 会员投稿入口 SQL 注入
---

## 一句话结论

EyouCMS 前台用全局配置里的 `url_screen_var`（值为 `ZXljbXM`，base64 解码即 `eycms`）作为"会员投稿/文章状态"场景的 URL 标记参数；携带 `ZXljbXM=1` 访问 `m=home&c=Lists` 控制器并伪造 Referer 后，产品评论/自定义字段参数（如颜色 `yanse`）未经防护直接进入 SQL，形成可被 sqlmap 利用的报错/布尔/时间盲注。

## 原理

- **标记参数充当场景开关**：`global.php` 中 `'url_screen_var' => 'ZXljbXM'` 的注释说明该 URL 变量用于会员投稿/文章状态的前台场景；请求带上它即被控制器当作"从会员投稿入口进入"处理，从而到达产品列表/自定义字段相关分支。该参数的使用需要前台注册用户权限，而前台开放注册。
- **隐藏控制器与自定义字段**：`m=home&c=Lists&a=index&tid=3` 为产品列表控制器；`yanse`（颜色）来自产品自定义字段配置，取值本应是系统选项，但实际从请求读取后未做过滤/参数化，直接拼进 SQL。
- **弱 Referer 校验**：控制器只校验请求来源页面（Referer 需为站内产品页），Referer 头可任意伪造，不构成访问控制。
- **注入证据**：`yanse=1'` 触发 `SQLSTATE[42000]: Syntax error ... near ''1'' at line 1`（ThinkPHP DbException），sqlmap 确认 `#1* (URI)` 为注入点，支持 boolean-based blind 与 time-based blind，DBMS 为 MySQL >= 5.0.11。
- **同文件多注入点**：该自定义字段控制文件里三个参数均可注入，只是构造的请求 URL 不同。
- 原文说明该漏洞已提交 CNVD 并在最新版本修复。

## 触发条件

- 目标为存在该前台自定义字段控制器的 EyouCMS（原文未给出精确受影响版本，更新到最新版即修复）。
- 攻击者可注册前台用户并登录（会员投稿权限）。
- 请求可设置 Referer 为站内合法页面（可伪造）。
- 无 WAF/参数过滤拦截引号等注入字符。

## 利用步骤

1. 注册并登录前台用户，取得会话 Cookie。
2. 访问正常产品页，记录其 URL 作为 Referer（如 `/?m=home&c=View&a=index&aid=89`）。
3. 构造 `GET /?ZXljbXM=1&a=index&c=Lists&m=home&tid=3&yanse=1'`，Referer 设为第 2 步页面。
4. 观察响应中的 1064 语法错误确认注入；将该请求（含 Cookie、Referer）交给 sqlmap 跑布尔/时间盲注。
5. 以同样的方式替换 `yanse` 为同文件其他自定义字段参数，测试其余注入点。

## PoC

```http
GET /?ZXljbXM=1&a=index&c=Lists&m=home&tid=3&yanse=1' HTTP/1.1
Host: target
Cookie: <前台用户会话>
Referer: http://target/?m=home&c=View&a=index&aid=89
Connection: close
```

```bash
sqlmap -u "http://target/?ZXljbXM=1&a=index&c=Lists&m=home&tid=3&yanse=1*" \
  --cookie "<前台用户会话>" \
  --referer "http://target/?m=home&c=View&a=index&aid=89" --batch
```

原文 sqlmap 结果：参数 `#1* (URI)` 可注入，boolean-based blind / time-based blind，后端 DBMS 为 MySQL >= 5.0.11。

## 变体与关联

- 通用手法：CMS 用 URL 标记参数区分"前台会员投稿/后台管理"等场景，若标记参数被当作访问控制，知道参数名即可进入未预期的控制器分支；Referer 校验只是弱校验。
- 同产品其他漏洞（知识库既有）：模板包含/后台模板 PHP 执行 RCE、头像文件名二次利用删除、weapp 下载安装包含配置等。
- 边界：站点关闭会员投稿或仅做展示时利用点可能不存在；最新版已修复；注入点依赖具体自定义字段配置（`yanse` 等字段存在时）。

## 检测与防御

- **修复**：升级到官方修复版本；对自定义字段参数做类型/枚举白名单校验（颜色字段只接受配置中的选项值），SQL 使用参数化查询。
- **访问控制**：不要用 URL 标记参数作为场景/权限开关；会员投稿入口应在服务端按会话与角色鉴权；Referer 校验需配合 CSRF token 或改为服务端状态。
- **检测**：请求同时出现 `ZXljbXM` 与引号、布尔/时间 payload；响应含 `SQLSTATE[42000]`/1064 错误；同一会话对 `tid`、`yanse` 等参数的批量变异请求。
