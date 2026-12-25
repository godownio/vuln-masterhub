---
id: web-php-rce-xyhcms-site-config-shorttag-filter-bypass
title: XYHCMS 3.6 后台网站设置写 site.php：<?php 黑名单被 <?= 短标签绕过，配置值落盘即被执行
type: scenario
domain: web
path: web/php/rce
technique: xyhcms-site-config-shorttag-filter-bypass
tags:
- php
- xyhcms
- cms
- rce
- config-write
- short-tag
- filter-bypass
- webshell
cve: []
severity: high
confidence: high
affected_versions: XYHCMS v3.6
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1184
  verified_at: '2026-12-13T19:44:35+08:00'
  notes: 已对照原文与图 01-04 核对：site.php 为 a:78 序列化配置、后台网站设置界面、站点描述填 <?=phpinfo();?>、保存后访问该文件输出 phpinfo 且与序列化文本混排（测试环境 PHP 5.4.45），短标签绕过 stripos 长标签黑名单成立；affected_versions 按原文 v3.6；未实际复现
url: /docs/web/php/rce/web-php-rce-xyhcms-site-config-shorttag-filter-bypass/
draft: false
kb_aliases:
- XYHCMS 命令执行
- XYHCMS 代码执行
- XYHCMS site.php 写马
- 禁止输入php代码 绕过
- <?=phpinfo();?> 绕过
- SystemController 配置注入
---

## 一句话结论

XYHCMS 3.6 后台「网站设置」把各配置项值原样写进 `App/Runtime/Data/config/site.php`，保存前的防护只用 `stripos($data[$key], '<?php')` 加一条正则做黑名单；在任意配置字段（如站点描述）填入短标签载荷 `<?=phpinfo();?>` 即可绕过，配置落盘后 site.php 被 PHP 解析（直接访问或被应用加载）即执行代码，取得 WebShell/服务器权限。

## 原理

- **sink 是配置写文件**：`App/Manage/Controller/SystemController.class.php` 的保存逻辑遍历提交的配置数组，把值写进 `site.php`（文件内容为序列化配置文本），未对值做输出编码或剥离 PHP 标签。
- **过滤只认 `<?php` 字面量**：代码如下——
  `if (stripos($data[$key], '<?php') !== false || preg_match($preg_param, $data[$key])) { $this->error('禁止输入php代码'); }`
  黑名单只匹配常规长标签 `<?php`，不匹配其它合法开标签。
- **`<?=` 是合法开标签**：PHP 中 `<?=` 等价于 `<?php echo`，自 PHP 5.4 起无论 `short_open_tag` 如何配置都始终可用；因此 `<?=phpinfo();?>` 不含子串 `<?php`，绕过 `stripos`，同时 `phpinfo()` 本身不含黑名单关键字，得以通过。
- **执行时机**：site.php 是 .php 文件，被 PHP 解析时会执行文件内任意 `<?= ... ?>` 片段；直接请求该路径（或应用后续加载该文件）即触发。实际回显中 phpinfo 页面顶部混有序列化配置文本，正说明 PHP 把该文件当模板执行了其中的短标签。
- **前提是后台权限**：该功能位于管理后台的网站设置，需要已登录的管理员会话；因此该漏洞通常作为后台入口后的持久化/提权手段（配合弱口令、未授权改密、CSRF 等进入后台）。

## 触发条件

- 目标为 XYHCMS v3.6（该版本发行包）。
- 攻击者拥有后台会话，可访问「网站设置」并保存配置。
- Web 进程对 `App/Runtime/Data/config/site.php` 有写权限（默认可写，否则配置功能本身失效）。
- site.php 可被 PHP 解析：Web 根覆盖 App 目录可直接访问，或应用在请求周期里加载该文件。

## 利用步骤

1. 登录后台，进入「网站设置」，任选一个会被保存为字符串的字段（如「站点描述」）。
2. 填入短标签载荷，例如 `<?=phpinfo();?>`，保存（其余字段保持原值，避免配置损坏）。
3. 保存后配置被写入 `App/Runtime/Data/config/site.php`，可通过正常浏览站点或直接请求该文件路径触发。
4. 页面输出 phpinfo（与序列化文本混排）即证明代码执行；将载荷换成 `<?=eval($_POST['x']);?>` 或 `<?=system($_GET['c']);?>` 获得命令执行/WebShell。
5. 后续可写文件、反弹 Shell、读取数据库配置等。

## PoC

站点描述字段值：

```text
<?=phpinfo();?>
```

生成后的 site.php 片段（序列化配置中的值被 PHP 执行）：

```text
a:78:{s:11:"CFG_WEBNAME";s:12:"我的网站";...;s:15:"CFG_DESCRIPTION";s:14:"<?=phpinfo();?>";...}
```

请求方式：保存配置后访问 `http://target/App/Runtime/Data/config/site.php`（或触发应用加载该配置的页面），可见 phpinfo 输出。

## 变体与关联

- 变体：同类短标签载荷 `<?=`、`<?`（受 `short_open_tag` 控制）以及 `<script language="php">`（PHP 5.x）都可用于绕过只匹配 `<?php` 的字面黑名单。
- 关联：[[web-php-rce-foxcms-sitemap-config-write-include-rce]]、[[web-php-rce-tuzicms-do-fenye-config-write-rce]]、[[web-php-rce-nzcms-wxpay-config-const-injection-webshell]]（其它 CMS 的后台配置写 PHP 文件 RCE，思路同源）
- 关联：[[web-generic-file-upload-script-language-php-longtag-content-filter-bypass]]（PHP 开标签黑名单绕过的另一种载荷形态）
- 边界：若配置保存前对 `<?` 做统一过滤/HTML 实体编码、或 site.php 被移出 Web 根且从不被 PHP include，则该链失效；后台若强制二次认证/WAF 拦截也会提高利用门槛。

## 检测与防御

- 检测：后台配置保存请求中出现 `<?`、`<?=`、`<script language="php">` 等 PHP 开标签；`App/Runtime/Data/config/*.php` 内容变更后站点出现异常输出/报错；配置文件被直接 HTTP 访问。
- 防御：保存前对值做严格的实体编码并对 `<?` 全部形态统一拦截（不要只匹配 `<?php`）；配置序列化写入 .php 文件时改为 `var_export` 到非 PHP 执行的存储（数据库/JSON），或写入时确保值不落入 PHP 解析上下文；配置目录移出 Web 根；后台启用 CSRF Token 与访问控制。
