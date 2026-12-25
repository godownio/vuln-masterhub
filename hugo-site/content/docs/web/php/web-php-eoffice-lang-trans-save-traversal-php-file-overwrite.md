---
id: web-php-eoffice-lang-trans-save-traversal-php-file-overwrite
title: 泛微 e-office 语言包保存接口目录穿越：target_lang_code/module 拼路径覆写任意 PHP 文件
type: scenario
domain: web
path: web/php
technique: eoffice-lang-trans-save-traversal-php-overwrite
tags:
- php
- weaver
- e-office
- path-traversal
- arbitrary-file-write
- lang-pack
- authenticated
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: '11.0'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T05:15:45+08:00'
  notes: 已通读全文并逐张核对 28/28 图片：saveTransData→saveStaticTransData→saveArrayToLangFile 调用链、dirPath 由 target_lang_code 拼接而 module 作文件名、platform=server 走 saveArrayAsPhp 的 file_put_contents(var_export)、请求响应与 ceshi.php 被覆写为 return array('b'=>'222') 均与卡内一致；卡片正确纠正了原文把 module 误称为穿越参数的表述；版本按原文标题 11.0 设置；无比赛名与泄漏字段
url: /docs/web/php/web-php-eoffice-lang-trans-save-traversal-php-file-overwrite/
draft: false
kb_aliases:
- 泛微 e-office 任意文件覆盖
- lang/trans-data/save 目录穿越
- target_lang_code 路径穿越
- saveArrayToLangFile
- 语言包写 PHP 文件
- var_export 覆写 php
---

## 一句话结论

泛微 e-office 11.0 后台的国际化语言包保存接口 `internationalization/lang/trans-data/save` 把 `target_lang_code` 拼进语言包目录、把 `lang_key` 中的模块名拼进文件名，最终 `$fileName = $dirPath . "/" . $module . ".php"` 后 `file_put_contents` 写入 `<?php ... return var_export($array, true);`；把 `target_lang_code` 设为 `../../...` 即可穿越到任意目录，覆写任意 `.php` 文件（内容为攻击者可控的 PHP 数组），造成文件篡改/变相删除，覆写应用会 include 的语言或配置文件可进一步改变程序行为。

## 原理

- **接口与参数**：`POST /eoffice/server/public/api/internationalization/lang/trans-data/save`，JSON body `{"target_lang_code":"../../...","data":[{"lang_key":"server.ceshi.b","lang_value":"222"}]}`；需要后台登录态（Bearer Token）。
- **调用链**：`LangTranslateService::saveTransData()` 读取 `data` 与 `target_lang_code`（$langCode），把每个 `lang_key` 按 `.` 拆成 `[$platform,$module,$key]`，组装 `$staticLangValues[$platform][$module][$key]=$lang_value`；随后遍历 platform/module 调用 `saveStaticTransData($langCode,$platform,$module,$values)`。
- **路径拼接**：`saveStaticTransData()` 先 `$dirPath = getLangFolderPath($platform,$langCode)`，再 `$fileName = $dirPath . "/" . $module . $this->getLangFileSuffix($platform)`——`$langCode` 来自请求 `target_lang_code`，`$module` 来自 `lang_key` 第二段；`platform=server` 时后缀为 `.php`。两处都未做 `../` 过滤与 realpath 前缀校验。
- **写入内容**：`saveArrayToLangFile()` 在 `$platform == "server"` 时走 `saveArrayAsPhp()`：`file_put_contents($file, "<?php" . $this->ctrl . " return " . var_export($array, true) . ";", LOCK_EX)`。内容由 `lang_key/lang_value` 经 `var_export` 生成——`var_export` 会正确转义字符串，不能直接注入任意 PHP 代码，但足以把目标文件覆盖成合法 PHP 数组返回文件。
- **危害**：可覆写任意进程可写路径下的 `.php` 文件：把业务文件内容替换成 `<?php return array('b' => '222');`（示例把 ceshi.php 的 11111 覆盖成该内容），造成文件破坏/变相删除；若覆写的是应用会 include/require 的语言包或配置数组，可改变翻译与配置逻辑，配合应用行为可能扩大影响。写入路径与文件名均可由请求控制，属于后台任意文件写入面。
- **为什么能成立**：`target_lang_code` 本应是语言短码（如 zh_CN），拼接进目录前没有任何白名单；`module` 亦然；`file_put_contents` 不校验最终路径是否落在语言包目录内。

## 触发条件

- 目标为泛微 e-office（示例 11.0），国际化/语言包管理功能可用，`lang/trans-data/save` 接口可达。
- 攻击者拥有后台账号（Bearer Token）或接口存在鉴权缺陷。
- 目标 php 文件路径对 Web 进程可写（如 Web 根下目录、可写的语言包目录）。
- 目标文件后缀为 `.php`（platform 取 `server`），或通过 platform 控制后缀/JSON 写入路径。

## 利用步骤

1. 登录后台，抓取语言包保存请求（或直接构造），确认 `target_lang_code`、`data[].lang_key/lang_value` 字段可控。
2. 选择要覆写的目标 `.php` 绝对/相对路径：`target_lang_code` 填足够的 `../` 序列，`lang_key` 第二段填目标文件名（不含 `.php`）。
3. 发送请求；响应 `{"status":1,"data":{"lang_key":"server.ceshi.b","lang_value":"222"}}`。
4. 查看目标文件，内容变为 `<?php return array ('b' => '222',);`——覆写成功。
5. 若目标是应用 include 的语言/配置文件，按应用逻辑构造键值改变行为；若只是破坏，得到变相文件删除。

## PoC

```http
POST /eoffice/server/public/api/internationalization/lang/trans-data/save HTTP/1.1
Host: target:8010
Authorization: Bearer <后台token>
Content-Type: application/json

{"target_lang_code":"../../../../../../../../../../../../../../","data":[{"lang_key":"server.ceshi.b","lang_value":"222"}]}
```

```text
# 写入结果（目标 ceshi.php 原内容 11111 被覆盖）
<?php
return array (
  'b' => '222',
);
```

说明：`../` 层数按目标目录深度调整；`lang_key` 形如 `<platform>.<module>.<key>`，platform 取 `server` 时按 PHP 数组写出。本卡未复跑目标。

## 变体与关联

- 变体：platform 取其它值（如 `mobile`）时写 JSON 文件（`saveArrayAsJson`），可用于覆写 .json 配置。
- 变体：若能把 `lang_value` 构造成更复杂类型（数组/对象），`var_export` 会写出对应 PHP 结构；字符串仍被转义，不能直接注入任意代码。
- 关联：[[web-generic-file-inclusion-ofcms-template-read-write-path-traversal]]（模板管理接口的目录穿越读写，同类"后台文件管理→任意路径写"）。
- 关联：[[web-php-taocms-file-manager-arbitrary-read-write-delete]]（PHP 后台文件管理器任意读写删）。
- 边界：需要登录态；目标路径需可写；内容受 var_export 限制，主要是文件覆盖/破坏与配置篡改，非直接代码执行。

## 检测与防御

- 防御：语言代码/模块名使用白名单（如 `^[a-z]{2}_[A-Z]{2}$`、模块名白名单）；拼接后做 `realpath` 并校验必须位于语言包根目录内；禁止请求参数参与文件名。
- 防御：语言/配置文件写入应使用固定路径与原子写入，必要时对生成内容做签名校验。
- 检测：`target_lang_code` 含 `../`、`lang_key` 含可疑模块名的请求；语言目录外出现 `<?php return array` 内容的文件；Web 目录 PHP 文件被非发布流程修改（文件完整性监控）。
