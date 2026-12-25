---
id: web-generic-xss-bagecms-site-setting-admin-email-footer-stored
title: BageCMS 3.1.0 后台站点设置的管理员邮箱无过滤，前台 footer.php 原样 echo 形成全站存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: bagecms-site-setting-admin-email-footer-stored-xss
tags:
- php
- bagecms
- cms
- xss
- stored-xss
- admin-panel
- config-injection
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
affected_versions: BageCMS 3.1.0
verification:
  verified_by: verifier-V891
  verified_at: '2026-11-17T05:16:34+08:00'
  notes: 已对照原文与截图核对：站点设置管理员邮箱保存 abc@qq.com<script>alert(111)</script>，前台 footer.php 原样 echo，弹窗 111 截图一致；_address/_telephone 等同类字段为同模板 echo
url: /docs/web/generic/xss/web-generic-xss-bagecms-site-setting-admin-email-footer-stored/
draft: false
kb_aliases:
- BageCMS 存储型 XSS
- 八哥CMS 站点设置 XSS
- admin_email XSS
- footer.php echo 输出
- 联系我们模块 XSS
---

## 一句话结论

BageCMS 3.1.0 后台「设置 → 站点设置」的「管理员邮箱」等配置项在保存时不做 HTML 过滤，前台模板 `footer.php` 的「联系我们」区块用 `<?php echo $this->_conf['admin_email'] ?>` 直接输出到页面；把邮箱填成 `abc@qq.com<script>alert(111)</script>` 后，任意访客每次打开前台首页都会执行该脚本，形成全站存储型 XSS。

## 原理

- **输入侧**：后台站点设置表单把地址、电话、传真、手机、管理员邮箱等字段以 POST 方式写入数据库配置（`_conf` 数组），文章实测在「管理员邮箱」输入框填入 `abc@qq.com<script>alert(111)</script>` 可正常保存，说明服务端未做标签黑名单、转义或类型校验。
- **输出侧**：前台公共模板 `footer.php` 中「联系我们」区块直接 `echo` 配置值：
  ```php
  <p class="home"><?php echo $this->_conf['_address']?></p>
  <p class="telephone"><?php echo $this->_conf['_telephone']?></p>
  <p class="telephone"><?php echo $this->_conf['_fax']?></p>
  <p class="mobile"><?php echo $this->_conf['_mobile']?></p>
  <p class="email"><?php echo $this->_conf['admin_email']?></p>
  ```
  PHP 的 `echo` 不做 HTML 转义，浏览器解析到 `<script>` 即执行，页面源码里 payload 以脚本节点形式出现（原文截图确认弹窗 111 在首页弹出）。
- **为什么是全站且持久**：值落在站点级配置而非单篇文章，`footer.php` 被所有前台页面包含，因此每次访问任意前台页面都会触发；无需再次交互，属于典型的「后台写一次、全站长期生效」存储型 XSS。

## 触发条件

- 目标为 BageCMS 3.1.0，站点使用含「联系我们」区块的默认模板（`footer.php` 直接 echo `_conf` 字段）。
- 攻击者能进入后台站点设置（管理员权限、CSRF、弱口令或后台接管链均可），在邮箱/地址/电话/手机等字段写入脚本。
- 前台页面被任意访客（含其他管理员）访问即触发。

## 利用步骤

1. 进入后台「设置 → 站点设置」。
2. 在「管理员邮箱」填入 `abc@qq.com<script>alert(111)</script>`（保持邮箱外形，便于绕过人工检查），提交保存。
3. 打开前台首页，页面加载 `footer.php` 时脚本执行、弹出 `111`；查看首页源码可见 `<script>alert(111)</script>` 位于「联系我们」的邮箱节点。
4. 把 payload 换成窃取 `document.cookie`、构造后台操作请求等脚本，可对访问前台的用户（包括管理员）持续生效。

## PoC

```html
<!-- 后台站点设置「管理员邮箱」提交值 -->
abc@qq.com<script>alert(111)</script>
```

前台 `footer.php` 输出：

```html
<p class="email">abc@qq.com<script>alert(111)</script></p>
```

浏览器执行后弹窗 `111`。

## 变体与关联

- 同一 `footer.php` 中的 `_address`、`_telephone`、`_fax`、`_mobile` 同样是无转义 `echo`，理论上都可作为注入点；本文仅实测「管理员邮箱」，其余字段可利用性应按目标实际模板确认。
- 该 XSS 可用于配合后台 CSRF（如 `web-generic-csrf-bagecms-admin-create-no-token-add-super-admin`）：管理员访问前台即中招，脚本再替攻击者向 `r=admini/admin/create` 提交添加管理员表单。
- 与库内 `web-generic-xss-zrlog-admin-otherwebsiteinfo-stored-config`、`web-generic-xss-zzcms-siteconfig-sitecount-stripfxg-config-stored` 同类：均为「后台站点配置 → 前台模板未转义输出」的存储型 XSS，产品与 sink 不同。

## 检测与防御

- 输出侧统一转义：`echo htmlspecialchars($this->_conf['admin_email'], ENT_QUOTES, 'UTF-8')`，或模板引擎默认转义；
- 输入侧对邮箱等字段做白名单校验（如邮箱格式），拒绝含 `<`/`>` 的值；
- 后台设置类接口加 CSRF Token 与二次确认，降低被 CSRF 直接写入恶意配置的风险；
- 部署 CSP（禁止内联脚本）作为纵深防御，并对站点配置变更做审计与告警。
