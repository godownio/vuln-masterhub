---
id: web-php-rce-hybbs-admin-template-plugin-zip-upload-unzip-webshell
title: HYBBS 后台模板/插件 ZIP 上传只校验扩展名，解压到 View/Plugin 目录落 PHP webshell
type: scenario
domain: web
path: web/php/rce
technique: hybbs-template-plugin-zip-upload-unzip-webshell
tags:
- php
- hybbs
- cms
- file-upload
- unzip
- webshell
- rce
cve: []
severity: high
confidence: high
affected_versions: HYBBS 2.3.2（原文审计版本）
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V886
  verified_at: '2026-11-17T03:33:26+08:00'
  notes: 已对照原文与 57 张截图核对：图38 update_view 中 Upload(exts=['zip'], maxSize=0, rootPath=TMP_PATH, autoSub=false)→file_path→Zip->unzip(file_path, VIEW_PATH)；图38/41 phpinfo.zip 内含 phpinfo.php；图42/45 解压后 View/phpinfo.php（<?php phpinfo();?>）；图48 访问 /view/phpinfo.php 出现 PHP 5.6.27 phpinfo。插件分支 update_code 同构（图52/53/54/55：Zip->unzip(file_path, PLUGIN_PATH)，Plugin/phpinfo.php 生成，图56 访问 /Plugin/phpinfo.php 出现 PHP 7.0.12 phpinfo）。卡中原理/触发条件/PoC 与原文一致（含 Upload 只校验外层 zip、解压不校验内容），PoC 未本机复跑。affected_versions 标注为 HYBBS 2.3.2（原文审计版本）。dedup：与鱼跃CMS/EMLOG/pluck 等主题 zip 解压写马为同模式不同产品，dedup_review 成立。无 sources/source_url。
url: /docs/web/php/rce/web-php-rce-hybbs-admin-template-plugin-zip-upload-unzip-webshell/
draft: false
kb_aliases:
- HYBBS 模板上传 getshell
- HYBBS 插件上传 getshell
- HYBBS zip 解压写马
- update_view update_code 解压
---

## 一句话结论

HYBBS 2.3.2 后台「上传模板 zip」（update_view）与「上传插件 zip」（update_code）只通过 Upload 类限制扩展名为 zip，上传成功后直接用 Zip 类解压到 `View/` 或 `Plugin/` 目录，不检查压缩包内文件名与内容；管理员上传一个内含 `phpinfo.php`/webshell 的 zip，即可把 PHP 文件写进 Web 目录并直接访问执行。

## 原理

- 两个上传接口的代码结构一致：
  - `$upload = new \Lib\Upload(); $upload->maxSize = 0; $upload->exts = array('zip'); $upload->rootPath = TMP_PATH; $upload->autoSub = false;`
  - `$info = $upload->upload();` 成功后取 `$file_path = TMP_PATH . $info['photo']['savename'];`
  - `$zip = L("Zip"); $zip->unzip($file_path, VIEW_PATH);`（模板）或 `$zip->unzip($file_path, PLUGIN_PATH);`（插件）。
- Upload 类只校验外层文件扩展名（`exts=['zip']`）与大小（maxSize=0 即不限制），没有校验 zip 内的条目名、路径或内容类型；Zip::unzip 原样解压。
- `View`、`Plugin` 目录位于 Web 根下且 PHP 可执行，压缩包内的 `.php` 文件解压后即可通过 URL 访问执行；也不存在随机化目标目录或解压后重命名等缓解。
- 攻击者需要管理员会话才能调用后台接口，属于「后台功能滥用型任意文件写」，而非未授权上传。

## 触发条件

- 已登录 HYBBS 后台（管理员）。
- 目标为存在 update_view/update_code 上传解压逻辑的 HYBBS 版本（原文审计 2.3.2）。
- `View`/`Plugin` 目录可写且 PHP 由 Web 服务器解析。
- 上传接口可正常接收 zip（无 CSRF/额外校验拦截）。

## 利用步骤

1. 构造 `phpinfo.zip`（或 shell.zip），包内根目录放 `phpinfo.php` 内容 `<?php phpinfo();?>`。
2. 登录后台，进入「外观&模板」点击「上传模板 zip」上传；或进入「插件」点击「上传插件 zip」上传。
3. 服务端把 zip 解压到 `HYBBS2.3.2/View/` 或 `HYBBS2.3.2/Plugin/` 目录。
4. 访问 `http://target/view/phpinfo.php` 或 `http://target/Plugin/phpinfo.php`，phpinfo 页面出现即代码执行。
5. 将包内文件替换为 webshell 即可长期控制；也可放 `.htaccess`/`.user.ini` 等做进一步利用。

## PoC

```text
phpinfo.zip
└── phpinfo.php      <?php phpinfo();?>
```

```text
# 后台：外观&模板 -> 上传模板 zip -> 选择 phpinfo.zip
# 后台：插件 -> 上传插件 zip -> 选择 phpinfo.zip

# 触发
GET /view/phpinfo.php
GET /Plugin/phpinfo.php
```

## 变体与关联

- [[web-php-rce-joomla-language-pack-zip-webshell]]：另一款 CMS 的语言包 zip 解压写 webshell，同为「只校验外层扩展名、解压不校验内容」。
- [[web-php-rce-cmseasy-update-admin-downfile-unzip-webshell]]、[[web-php-rce-jizhicms-plugin-update-download-unzip-webshell]]：后台下载+解压写马，本卡为直接上传 zip 解压。
- [[web-php-rce-hybbs-plugin-template-name-code-injection-conf-php]]：同一 HYBBS 后台的配置代码注入，可与本卡的 zip 上传互为替代入口。
- 变体：zip 内可使用目录结构把文件放到任意子目录；也可压缩包含 `.htaccess` 修改解析规则、包含 `.php5`/`.phtml` 等可执行后缀。

## 检测与防御

- 检测：后台上传 zip 后 View/Plugin 目录新增 PHP 文件；zip 内容含 .php/.phtml/.htaccess；Web 对 `/view/*.php`、`/Plugin/*.php` 的直接访问（尤其非官方文件名）。
- 防御：上传后校验 zip 条目名与内容类型，禁止 .php 等可执行后缀；解压到 Web 根之外或随机不可猜目录；对解压结果做病毒/静态扫描；限制后台权限。
- 加固：Web 目录禁止写可执行脚本（文件完整性监控），后台强口令与访问控制。
