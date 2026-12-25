---
id: web-php-framework-laravel-compiled-view-sha1-expired-recompile
title: Laravel 编译视图缓存：storage/framework/views/<sha1(模板绝对路径)>.php 按 mtime 判过期，删除编译文件强制 Blade 重编译
type: scenario
domain: web
path: web/php/framework
technique: laravel-compiled-view-sha1-expired-recompile
tags:
- php
- laravel
- framework
- blade
- view-cache
- file-delete
- template
- compile
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1419
  verified_at: '2026-12-20T10:35:19+08:00'
  notes: 已对照原文核对：Compiler::getCompiledPath 的 sha1(绝对路径) 公式与 isExpired 的 mtime 判定、sha1 计算示例与原文一致；卡内已说明其为完整利用链的一环；未实际复现。
url: /docs/web/php/framework/web-php-framework-laravel-compiled-view-sha1-expired-recompile/
draft: false
kb_aliases:
- Laravel 编译视图缓存删除重编译
- storage/framework/views sha1 文件名
- Laravel 视图不更新
- Compiler isExpired 过期判定
- Blade 模板重编译
---

## 一句话结论

Laravel 把每个 Blade 模板编译成 `storage/framework/views/`（`view.compiled`）下的 `<sha1(模板绝对路径)>.php`，`Compiler::isExpired()` 只在编译文件不存在或模板 mtime ≥ 编译文件 mtime 时才重编译；因此一个 mtime 更新的陈旧/预置编译文件会持续压制真实模板（原文 `/flag` 一直渲染出 no flag）。攻击者一旦拥有任意文件删除能力，按 sha1 公式定位并删除该编译文件，再访问页面即可强制 Blade 从源模板重新编译并渲染真实内容。

## 原理

- **编译路径公式**（`Illuminate\View\Compilers\Compiler::getCompiledPath`）：
  ```php
  public function getCompiledPath($path)
  {
      return $this->cachePath.'/'.sha1($path).'.php';
  }
  ```
  `$path` 是模板文件的**绝对路径**（如 `<webroot>/resources/views/auth/flag.blade.php`），`cachePath` 默认 `storage/framework/views`（`config/view.php` 的 `compiled`）。
- **过期判定**（`Compiler::isExpired`）：
  ```php
  public function isExpired($path)
  {
      $compiled = $this->getCompiledPath($path);

      if (! $this->files->exists($compiled)) {
          return true;
      }

      $lastModified = $this->files->lastModified($path);

      return $lastModified >= $this->files->lastModified($compiled);
  }
  ```
  只看 mtime：编译文件存在且比模板「新」→ 认为未过期，直接 `require` 旧的编译结果，模板怎么改都不生效；编译文件被删或模板 mtime 追平/超过编译文件时才重新编译。
- **为什么删了就能改变输出**：删除编译文件后 `exists($compiled)` 为 false → `isExpired` 返回 true → 本次请求即从 Blade 源重新编译并执行，此前被陈旧编译文件压住的真实模板逻辑（原文读取 flag 并渲染）才会运行。
- **为什么能定位文件**：模板绝对路径一旦可知（配置泄露、报错信息、部署约定、站点提示等；原文由站点内「nginx 默认配置」的提示推出 webroot 为 `/usr/share/nginx/html`），sha1 是确定性的：`sha1('/usr/share/nginx/html/resources/views/auth/flag.blade.php') = 34e41df0934a75437873264cd28e2d835bc38772`，编译文件即 `storage/framework/views/34e41df0934a75437873264cd28e2d835bc38772.php`。
- **前提是删除/改写能力**：应用自己不会重编译（mtime 没变），需要攻击者已具备任意文件删除原语（如 PHAR 反序列化 gadget 的 unlink）或写入原语；同时 `storage/framework/views` 需对 web 进程可写，重新编译才能成功。

## 触发条件

- Laravel 视图使用 Blade 编译缓存，且目标编译文件存在、mtime ≥ 模板 mtime（陈旧/预置/部署未清理 `view:clear`）。
- 攻击者能取得模板绝对路径，算出 sha1 文件名。
- 已掌握任意文件删除（或写）原语，例如 `phar://` + SwiftMailer `TemporaryFileByteStream::__destruct` 的 unlink。
- `storage/framework/views`（或 `view.compiled` 配置目录）对 web 进程可写。

## 利用步骤

1. 由泄露/报错/部署提示得到 webroot 绝对路径，拼出目标模板绝对路径 `<webroot>/resources/views/<view>.blade.php`。
2. 计算 `sha1(<模板绝对路径>)`，得到编译文件 `<webroot>/storage/framework/views/<sha1>.php`（若 `view.compiled` 被改过则以该配置目录为准）。
3. 用任意文件删除原语删除该编译文件。
4. 重新访问对应页面（原文 `/flag`）：`isExpired=true` → Blade 重新编译 → 输出真实内容。
5. 若目录不可写或路径算错，观察框架报错（可当作路径/权限的 oracle 继续修正）。

## PoC

```php
// Laravel 5.x 编译缓存路径（与 Illuminate\View\Compilers\Compiler 一致）
$template = '/var/www/html/resources/views/some/page.blade.php';
$compiled = '/var/www/html/storage/framework/views/' . sha1($template) . '.php';

// 步骤 3 由攻击者的文件删除原语完成：
// unlink($compiled);
```

```php
// 原文实测：计算目标模板的编译文件名
echo sha1('/usr/share/nginx/html/resources/views/auth/flag.blade.php');
// 34e41df0934a75437873264cd28e2d835bc38772
// -> storage/framework/views/34e41df0934a75437873264cd28e2d835bc38772.php
```

删除后用原请求（GET `/flag`）触发重编译，即得到带真实 flag 的页面；过期判定源码即上文 `isExpired()`。

## 变体与关联

- 变体：具备文件写能力时不必删除——直接改写编译文件（编译缓存投毒），或 `touch` 模板使其 mtime ≥ 编译文件，都能让编译结果更新。
- 关联：`[[web-php-deserialization-swiftmailer-temporaryfilebytestream-phar-file-delete]]`（原文用 PHAR unlink 链完成本卡第 3 步的删除）。
- 关联：`[[web-php-rce-hkcms-template-edit-short-tag-recompile]]`、`[[web-php-framework-thinkphp32-show-fetch-content-eval-rce]]`（其它框架的模板编译缓存机制与重编译利用）。
- 边界：本卡是完整利用链中的一环，单独不构成漏洞；「陈旧编译缓存」多见于部署未清理、mtime 异常或题目预置；目标是让真实模板被重新渲染。

## 检测与防御

- 发布/更新模板后执行 `php artisan view:clear`（构建期用 `view:cache`）；保证部署流程清理 `storage/framework/views`。
- 消除任意文件删除/写入原语（根本）；收敛 `storage/framework/views` 的写权限与可访问主体。
- 监控 `storage/framework/views` 下文件的非预期删除/修改（inotify/auditd/文件完整性监控）。
- 监控模板重编译与编译失败报错（可能是攻击者试探删除或路径计算的信号）。
