---
id: web-generic-file-upload-jquery-file-upload-uploadhandler-imagick-pingimage-rce
title: jQuery-File-Upload <= 9.x PHP 端默认用 Imagick::pingImage 校验上传图片：上传即在未授权端点触发 ImageMagick/Ghostscript 解析链 RCE（修复为 image_library=0 走 GD）
type: scenario
domain: web
path: web/generic/file-upload
technique: jquery-file-upload-uploadhandler-imagick-pingimage-image-parse-rce
tags:
- file-upload
- jquery-file-upload
- php
- imagick
- imagemagick
- ghostscript
- pingimage
- rce
- unauth
cve: []
severity: high
confidence: medium
affected_versions: jQuery-File-Upload <= 9.x（原文标题标注）
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1412
  verified_at: '2026-12-20T07:25:37+08:00'
  notes: 已对照原文核对：UploadHandler.php get_image_size 源码摘录、image_library 非0时优先 Imagick::pingImage（===2 时 identify -ping）的分派逻辑、修复为 image_library=0(GD) 均与原文一致；原文未给出完整 PoC 载荷，卡片已如实注明并引用关联卡；未授权前提源于 9.22.0 前 PHP 上传端默认无认证；affected_versions 依原文标题标注 <= 9.x；domain 与 path 一致。
url: /docs/web/generic/file-upload/web-generic-file-upload-jquery-file-upload-uploadhandler-imagick-pingimage-rce/
draft: false
kb_aliases:
- jQuery-File-Upload RCE
- jQuery File Upload 命令执行
- blueimp UploadHandler Imagick
- UploadHandler.php 图片校验 RCE
- pingImage 校验触发 RCE
- jQuery-File-Upload ImageMagick
---

## 一句话结论

jQuery-File-Upload 的 PHP 上传端 `server/php/UploadHandler.php` 默认用 Imagick 校验上传的图片（`Imagick::pingImage()` 取宽高，次选 `identify -ping`），攻击者向未授权上传接口提交恶意图片，服务端在"校验"这一步就把它交给 ImageMagick 解析（PS/PDF 经 delegate 调 Ghostscript），可借 ImageMagick/Ghostscript 已知解析漏洞以 Web 进程权限执行任意命令；把 `image_library` 改为 0（GD）即可切断该链。

## 原理

- **触发点**：jQuery-File-Upload 的 PHP 组件在处理上传后落盘文件，对图片调用 `get_image_size($file_path)` 获取宽高。该函数按 `options['image_library']` 分派：为 1 且 PHP 加载了 imagick 扩展时执行 `$image = new \Imagick(); $image->pingImage($file_path)`；为 2 时执行 `identify -ping <escapeshellarg(file_path)>`；为 0 时退回 GD 的 `getimagesize()`。原文指出 PHP 上传处理中"优先使用了 Imagick 来校验上传的图片"。
- **为什么危险**：`pingImage`/`identify -ping` 只是 ImageMagick 按文件内容（魔数）识别格式并读头部，但它仍由 ImageMagick 及其 delegate 解析攻击者可控的文件内容。PS/PDF/EPS 等格式交给 Ghostscript（`gs`）处理，MVG/MSL/SVG 等由 ImageMagick 自身解析。ImageMagick/Ghostscript 近年有多个解析/沙箱逃逸类命令执行漏洞（原文列举：Ghostscript `-dSAFER` 沙箱问题、policy.xml 默认不禁用 PS coder 的问题、GraphicsMagick/ImageMagick 经文件名触发 `popen()` shell 的问题），恶意图片内容碰到这些漏洞即命令执行。
- **为什么在"上传校验"就生效**：解析发生在上传请求处理过程中（文件刚落盘即取宽高），不需要等缩略图生成、文件被访问或二次渲染；命令在 ImageMagick/Ghostscript 子进程中执行，不经过 PHP 的 `system`/`exec`（`identify` 分支本身对路径用了 `escapeshellarg`，问题在文件内容而非命令行注入）。
- **修复**：把 `'image_library'` 设为 0，使用 GD 库缩放/校验图片，不再把不可信文件交给 ImageMagick。

## 触发条件

- 目标部署了 jQuery-File-Upload 的 PHP 上传端（默认示例 `/server/php/` 一类端点）且上传接口对未授权用户开放。
- 服务端 PHP 启用了 imagick 扩展且 `image_library` 仍为 imagick（或配置为 identify 二进制），使上传文件进入 ImageMagick 解析。
- 服务端 ImageMagick/Ghostscript 版本或策略存在可利用漏洞（未升级、未用 policy.xml 禁用 PS/PDF/MVG/MSL 等 coder）；具体成功率取决于版本与 policy。
- 上传的文件能进入图片校验分支（被 handler 当作图片处理）；ImageMagick 按内容魔数识别格式，扩展名不保证能挡住。

## 利用步骤

1. 识别目标使用 jQuery-File-Upload PHP 端（前端 `jquery.fileupload` 资源、`/server/php/` 端点、上传响应 JSON 含 `image_width`/`image_height` 等）。
2. 判断服务端图片库走 Imagick（能返回图片宽高、PHP 错误/phpinfo 可见 imagick 扩展）及大致 ImageMagick/Ghostscript 版本面。
3. 按目标版本构造恶意图片内容（如 Ghostscript `%pipe%` 系列、ImageTragick MVG `fill url()` 系列等，见关联卡），包装为可被上传接口接受的文件提交。
4. 未授权 POST 上传到该端点：handler 落盘 → `get_image_size` → `pingImage`/`identify -ping` → ImageMagick/Ghostscript 解析触发漏洞，命令以 Web 进程用户执行（在上传请求内触发）。
5. 用反连 shell / DNS 外带 / 写文件验证执行结果；若版本或 policy 阻断，换用对应版本的另一类载荷。

## PoC

原文未给出完整 PoC 载荷，仅给出触发点源码与修复方式；可用载荷参见关联卡 [[web-generic-file-upload-ghostscript-ps-pipe-command-execution]] 与 [[web-php-rce-imagemagick-cve-2016-3714-mvg-command-injection]]，需按目标版本与 policy 选用。

触发点源码（UploadHandler.php `get_image_size` 摘录）：

```php
protected function get_image_size($file_path) {
    if ($this->options['image_library']) {
        if (extension_loaded('imagick')) {
            $image = new \Imagick();
            try {
                if (@$image->pingImage($file_path)) {
                    $dimensions = array($image->getImageWidth(), $image->getImageHeight());
                    $image->destroy();
                    return $dimensions;
                }
                return false;
            } catch (\Exception $e) {
                error_log($e->getMessage());
            }
        }
        if ($this->options['image_library'] === 2) {
            $cmd = $this->options['identify_bin'];
            $cmd .= ' -ping '.escapeshellarg($file_path);
            exec($cmd, $output, $error);
            // ... 从 identify 输出解析宽高
        }
    }
    return @getimagesize($file_path);
}
```

修复配置：

```php
// 0 = GD, 1 = imagick (if installed, falls back to GD), 2 = ImageMagick convert binary
'image_library' => 0
```

## 变体与关联

- 变体：`image_library = 2` 时改为对上传文件执行 `identify -ping <文件>`，同样把不可信内容交给 ImageMagick；`image_library = 0` 走 GD `getimagesize()`，不触发该链。
- 关联：[[web-generic-file-upload-ghostscript-ps-pipe-command-execution]]——上传伪装图片/PDF 触发 Ghostscript/ImageMagick 管道执行的通用载荷集（PS `%pipe%`、MVG image Over）。
- 关联：[[web-php-rce-imagemagick-cve-2016-3714-mvg-command-injection]]——ImageTragick MVG `fill url()` 载荷。
- 关联：jQuery-File-Upload 其他问题卡 [[web-generic-file-upload-jquery-file-upload-htaccess-guard-invalid-unauth-upload]]（CVE-2018-9206 未授权任意上传）、[[web-generic-auth-jquery-file-upload-unauth-list-delete-idor]]（未授权列表/删除）。
- 边界：`image_library=0`（GD）或未装 imagick、ImageMagick/Ghostscript 已修复或用 policy.xml 禁用相关 coder 时失效；执行受 Web 进程权限与容器/沙箱限制。

## 检测与防御

- 防御：把 UploadHandler.php 的 `'image_library'` 改为 `0`（GD）；或移除/不用 imagick；ImageMagick 用 policy.xml 禁用 PS/EPS/PDF/MVG/MSL 等 coder，并升级 Ghostscript；上传端加认证、对上传文件做真实类型校验并重编码；图片处理放独立低权限容器、限制出网。
- 检测：上传文件中出现 `%!PS`、`%pipe%`、`putdeviceprops`、`putdeviceparams`、`push graphic-context`、`fill 'url(`、`image Over` 等特征；Web 进程在处理上传请求时派生 `gs`/`convert`/`curl`/`sh` 等子进程；上传目录出现内容与扩展名不符的文件。
