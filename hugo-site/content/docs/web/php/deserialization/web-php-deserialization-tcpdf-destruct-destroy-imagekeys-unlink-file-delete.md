---
id: web-php-deserialization-tcpdf-destruct-destroy-imagekeys-unlink-file-delete
title: PHP 对象注入借 TCPDF::__destruct→_destroy 删除任意文件：imagekeys 数组 unlink 与 K_PATH_CACHE 前缀穿越
type: scenario
domain: web
path: web/php/deserialization
technique: tcpdf-destruct-destroy-imagekeys-unlink-arbitrary-file-delete
affected_versions: GiveWP <= 3.14.1
tags:
- php
- deserialization
- object-injection
- pop-chain
- tcpdf
- gadget
- unlink
- arbitrary-file-delete
- path-traversal
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1163
  verified_at: '2026-12-13T14:20:43+08:00'
  notes: 已对照原文与截图核对：TCPDF __destruct 调 _destroy，imagekeys 分支存在 K_PATH_CACHE 前缀判断与 unlink，卡内已说明需前缀加路径穿越，PoC 调整合理
url: /docs/web/php/deserialization/web-php-deserialization-tcpdf-destruct-destroy-imagekeys-unlink-file-delete/
draft: false
kb_aliases:
- TCPDF 任意文件删除
- TCPDF _destroy unlink
- imagekeys gadget
- TCPDF 析构 gadget
- GiveWP vendor 文件删除
- tcpdf 反序列化删文件
---

## 一句话结论

在任意可控反序列化点注入一个 `TCPDF` 对象并把 `imagekeys` 设为目标文件路径数组，请求结束析构时 `__destruct()` 调用 `_destroy(true)` 对每个元素 `@unlink($file)`，即可删除 Web 进程有权限的文件；源码对路径有 `strpos($file, K_PATH_CACHE) === 0` 前缀检查，需以 `K_PATH_CACHE` 开头再接 `../` 穿越逃出缓存目录。GiveWP <= 3.14.1 的 vendor 内就带有 `tecnickcom/tcpdf`，可与其 give_title 对象注入点串联。

## 原理

- **析构自动触发**：`TCPDF::__destruct()` 调用 `$this->_destroy(true)`。反序列化结束、对象被回收时即执行，不依赖后续业务代码再碰到该对象——任何“字符串被 maybe_unserialize 成对象”的位置都足以完成删除。
- **_destroy 的删除分支**：`$destroyall=true`、且 `self::$cleaned_ids` 中不含本对象 `file_id` 时进入清理逻辑：
  - 若设置 `file_id`：`opendir(K_PATH_CACHE)`，删除文件名以 `tcpdf_<file_id>_` 开头的临时文件（仅限缓存目录内）。
  - 若设置 `imagekeys`：`foreach ($this->imagekeys as $file)`，满足 `strpos($file, K_PATH_CACHE) === 0 && TCPDF_STATIC::file_exists($file)` 时 `@unlink($file)`。
- **前缀检查为何可绕**：`strpos($file, K_PATH_CACHE) === 0` 只要求目标路径以缓存目录字符串开头，不做规范化/realpath 校验；传入 `K_PATH_CACHE . '../../../../wp-config.php'` 时字符串前缀成立，而 `unlink` 解析 `..` 后落在任意位置，实现任意文件删除。`imagekeys`、`file_id` 均为 public 属性，可被反序列化数据完全控制。
- **成立前提**：攻击者掌握或能推断 `K_PATH_CACHE` 常量的实际值（TCPDF 配置里通常为插件 `vendor/tecnickcom/tcpdf/cache/` 或系统临时目录，带尾斜杠）；目标文件存在且 Web 进程对其有删除权限。

## 触发条件

- 存在攻击者可控的 `unserialize()`/`maybe_unserialize()`/phar metadata 反序列化入口（本例为 GiveWP donation 的 donor meta 字段）。
- 应用加载了 TCPDF（GiveWP vendor 自带；其他打包 TCPDF 的 PHP 应用同样适用）。
- 已知 `K_PATH_CACHE` 路径；目标文件存在、PHP 进程可写其父目录。
- PHP 进程与 web 用户一致（常规部署），删除影响 Web 可删除的一切文件（如 `wp-config.php`、`.htaccess`、安装锁文件等）。

## 利用步骤

1. 确定注入点能把序列化串还原为对象（GiveWP 场景见关联卡：give_title → donor meta → maybe_unserialize）。
2. 构造 `TCPDF` 对象：`file_id` 随便填（如 123，避开 `cleaned_ids` 静态去重且让首个分支无害执行），`imagekeys = [K_PATH_CACHE . '../../../../目标文件']`。
3. `serialize()` 后按入口编码要求处理（GiveWP 场景要过三次 `stripslashes_deep`，反斜杠写 4 份）。
4. 提交到注入点；对象写入库后，在同一请求的邮件 tag 渲染阶段被 maybe_unserialize 还原，请求结束时 `__destruct → _destroy(true) → @unlink` 删除目标文件。
5. 访问目标路径（如请求 `wp-config.php` 返回 404/500 变化）确认删除；测试后恢复环境。

## PoC

原文最小序列化脚本：

```php
<?php
class TCPDF
{
    public $file_id;
    public $imagekeys = array();
    public function __construct()
    {
        $this->file_id = 123;
        $this->imagekeys = ['file_you_want_to_delete'];
    }
}
echo serialize(new TCPDF());
```

按源码前缀检查调整后的实际利用载荷（`K_PATH_CACHE` 按目标配置替换，例如插件目录下 `.../vendor/tecnickcom/tcpdf/cache/`）：

```php
<?php
class TCPDF {
    public $file_id = 123;
    public $imagekeys;
}
$t = new TCPDF();
$t->imagekeys = ['/var/www/html/wp-content/plugins/give/vendor/tecnickcom/tcpdf/cache/../../../../../wp-config.php'];
echo serialize($t);
```

说明：原文只给出 `imagekeys=['file_you_want_to_delete']` 的最小 payload 并提示“可能还需要用 `../` 或 `..\` 进行路径穿越”；截图中 `_destroy` 明确存在 `strpos($file, K_PATH_CACHE) === 0` 前缀判断，故实际利用必须补 `K_PATH_CACHE` 前缀。Windows 目标可用 `..\` 分隔符。

## 变体与关联

- **在 GiveWP 链中作为替代 sink**：同一对象注入点（give_title → donor meta → maybe_unserialize）可换成 TCPDF 删除文件，见 `[[web-php-deserialization-wordpress-givewp-give-title-donor-meta-unserialize-pop-rce]]`。
- **phar 触发**：该 gadget 同样可写入 phar metadata，借 `phar://` 文件操作触发反序列化后在请求结束析构删除文件（PHP < 8.0 或仍反序列化 metadata 的环境）。
- **其他析构删除 gadget 对比**：PhpOffice XMLWriter `tempFileName` unlink（`[[web-php-deserialization-phpoffice-xmlwriter-phar-file-delete]]`）、同名方法替换 `Delete()` 链（`[[web-php-deserialization-pop-tostring-samename-method-unlink-file-delete]]`）、ZipArchive 覆盖/删除（`[[web-php-deserialization-ziparchive-overwrite-file-delete]]`）；TCPDF 的特点是通过常量前缀 + 目录穿越满足路径检查。
- **同组件其他面**：TCPDF 还被用于 SSRF/文件读取（link href 等），见 `[[web-generic-ssrf-tcpdf-link-href-filegetcontents-gopher]]`。

## 检测与防御

- **修复**：升级 GiveWP；生产依赖不要保留未使用的 TCPDF 等打印库；禁止对用户可控 meta 做 maybe_unserialize（`allowed_classes=false` 或改 JSON）。
- **代码层**：删除类析构逻辑对路径做 `realpath()` 校验并限定在缓存目录内；`imagekeys` 不接受外部输入；避免在请求生命周期内自动析构执行文件操作。
- **检测**：序列化数据中出现 `TCPDF`、`imagekeys`、含 `../`/`..\` 的路径；`unlink` 调用栈来自 `tcpdf.php::_destroy`；缓存目录外文件异常消失、`wp-config.php`/`.htaccess` 等敏感文件 404。
- **加固**：Web 进程对配置目录只读；`open_basedir` 限制；文件完整性监控。
