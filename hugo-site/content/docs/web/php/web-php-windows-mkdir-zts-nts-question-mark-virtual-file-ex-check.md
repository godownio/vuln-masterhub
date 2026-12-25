---
id: web-php-windows-mkdir-zts-nts-question-mark-virtual-file-ex-check
title: 'Windows 下 PHP mkdir() 的 ZTS/NTS 与 recursive 分支差异：路径含 ? 或 * 被 virtual_file_ex 拒绝（Invalid path），NTS+recursive=false 走 CreateDirectoryW 不检查；WordPress 图像 RCE PoC 用 # 代替 ? 绕过'
type: scenario
domain: web
path: web/php
technique: windows-php-mkdir-zts-nts-question-mark-virtual-file-ex
tags:
- php
- windows
- mkdir
- zts
- nts
- virtual-file-ex
- path-traversal
- wordpress
- parser-differential
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1344
  verified_at: '2026-12-17T04:25:30+08:00'
  notes: '已对照原文全文与13张截图核对：php_plain_files_mkdir 分支（recursive→expand_filepath_with_mode/virtual_file_ex，!recursive→php_mkdir→php_mkdir_ex→VCWD_MKDIR）、virtual_file_ex 的 ZEND_WIN32 memchr ''*''/''?'' 检查、VCWD_MKDIR 三处定义、#ifdef ZTS #define VIRTUAL_DIR、virtual_mkdir 与 php_win32_ioutil_mkdir(CreateDirectoryW)、NTS/TS 测试输出与结果表（recursive=false 时 NTS success/TS No error；recursive=true 均 Invalid path）、WordPress 4.9.8 截图及用 # 绕过均与原文一致；原文的 php-7.0.12-nts、php-7.2.16 属测试环境版本，未设 affected_versions；未复跑。'
url: /docs/web/php/web-php-windows-mkdir-zts-nts-question-mark-virtual-file-ex-check/
draft: false
kb_aliases:
- PHP mkdir Windows TS NTS 差异
- virtual_file_ex Invalid path
- VCWD_MKDIR virtual_mkdir
- Windows mkdir 问号路径
- WordPress 图像 RCE mkdir 无法生成
- 井号代替问号建目录
- php_win32_ioutil_mkdir CreateDirectoryW
---

## 一句话结论

Windows 上 PHP 的 `mkdir()` 对含 `?`/`*` 的路径处理取决于 PHP 是否线程安全（ZTS/NTS）与 `recursive` 参数：`recursive=true`（如 WordPress 的 `wp_mkdir_p`）任何构建都会先走 `expand_filepath_with_mode → virtual_file_ex`，其中 `ZEND_WIN32` 分支用 `memchr` 检查路径是否含 `*` 或 `?`，命中即失败并报 `mkdir(): Invalid path`；`recursive=false` 时 NTS 走 `php_win32_ioutil_mkdir → CreateDirectoryW` 不做该检查（含 `?` 的穿越路径能建出目录），ZTS 因 `#ifdef ZTS #define VIRTUAL_DIR` 走 `virtual_mkdir → virtual_file_ex` 同样失败（报 `No error`）。因此复现 WordPress 图像 RCE 时用 `?` 的 PoC 建目录失败，需把 `?` 换成 `#`（不在检查字符内）绕过。

## 原理

- **入口**：`main/streams/plain_wrapper.c` 的 `php_plain_files_mkdir()`，`recursive = options & PHP_STREAM_MKDIR_RECURSIVE`。`!recursive` → `php_mkdir(dir, mode)`；`recursive` → `expand_filepath_with_mode(dir, buf, NULL, 0, CWD_EXPAND)`，失败则 `php_error_docref(NULL, E_WARNING, "Invalid path"); return 0;`。
- **recursive=true**：`expand_filepath_with_mode()` → `virtual_file_ex()`，在 `#ifdef ZEND_WIN32` 中：
  ```c
  if (memchr(resolved_path, '*', path_length) || memchr(resolved_path, '?', path_length)) {
      return 1;
  }
  ```
  路径含 `*` 或 `?` 直接返回失败 → `expand_filepath_with_mode` 返回 NULL → `mkdir(): Invalid path`。TS 与 NTS 都走这条，所以 recursive=true 均失败。
- **recursive=false**：`php_mkdir()` → `php_mkdir_ex()`：先 `php_check_open_basedir(dir)`，再 `VCWD_MKDIR(dir, (mode_t)mode)`。`VCWD_MKDIR` 在 `Zend/zend_virtual_cwd.h` 有三处定义：
  ```c
  #ifdef VIRTUAL_DIR
  #define VCWD_MKDIR(pathname, mode) virtual_mkdir(pathname, mode)
  #elif defined(ZEND_WIN32)
  #define VCWD_MKDIR(pathname, mode) php_win32_ioutil_mkdir(pathname, mode)
  #else
  #define VCWD_MKDIR(pathname, mode) mkdir(pathname, mode)
  #endif
  ```
  同一头文件里 `#ifdef ZTS` 才 `#define VIRTUAL_DIR`。
- **ZTS（线程安全）** → `virtual_mkdir()`：先 `virtual_file_ex(&new_state, pathname, NULL, CWD_FILEPATH)`，同样撞上 `*`/`?` 检查 → 返回 -1（errno 未设置，PHP 显示 `mkdir(): No error`）。
- **NTS（Windows）** → `php_win32_ioutil_mkdir()`：把路径转成 wchar 后直接 `CreateDirectoryW(pathw, NULL)`，没有 `*`/`?` 检查 → Win32 路径规范化把 `1.jpg?.../../2` 解析成 `2` 并成功创建目录。
- **实测结果（Windows）**：

  | Windows | thread-safe (ZTS) | non-thread safe (NTS) |
  | --- | --- | --- |
  | recursive=false | fail (No error) | **success** |
  | recursive=true | fail (Invalid path) | fail (Invalid path) |

- **与 WordPress 图像 RCE 的关系**：WordPress 的 `wp_mkdir_p` 指定 `recursive=true`，所以 PoC 里含 `?` 的目录穿越路径（如 `.../uploads/2019/02/admin.jpeg?.../../../1`）会报 `Invalid path` 无法建目录；当时改用 `#` 绕过（`#` 不在 `memchr` 检查的 `*`/`?` 内，且是 Windows 合法文件名字符，配合后面的 `..` 抵消路径组件）。
- **为什么 ZTS 有“虚拟目录”**：ZTS 用 TSRM（线程安全资源管理器）为每个线程复制一份全局资源，`ts_allocate_id()` 分配线程安全资源 id（模块初始化时完成），`tsrm_get_ls_cache()` 按线程 `tls_key` 取出对应值；`VIRTUAL_DIR` 即按资源 id 取当前线程的 cwd 状态，避免线程间竞争。这也正是 ZTS 下 mkdir 会多出 `virtual_file_ex` 校验的原因。

## 触发条件

- Windows 上运行的 PHP（ZTS 或 NTS），代码用 `mkdir($path, ..., $recursive)` 构造含 `?` 或 `*` 的目录路径（典型：WordPress `wp_mkdir_p`，或复现图像裁剪 RCE 时用 `?` 在文件名后拼 `../` 穿越）。
- `recursive=true`（任何构建）或 ZTS 构建（recursive=false）时，路径中的 `?`/`*` 会触发 `virtual_file_ex` 失败。
- 只有 NTS 构建且 `recursive=false` 的 mkdir 才能让含 `?` 的路径直接进入 CreateDirectoryW。

## 利用步骤

1. 确认目标是 Windows PHP，并判定 ZTS/NTS（`phpinfo()` 的 Thread Safety enabled/disabled，或按本卡行为差异探测）。
2. 若要复现的代码/应用用 `recursive=true`（如 WordPress `wp_mkdir_p`）：含 `?`/`*` 的路径必定 `Invalid path`，把 `?` 换成 `#` 等不在 `*?` 检查内的字符构造等价穿越 payload（如 `admin.jpeg#.../../../1`）。
3. 若自己可控 `recursive=false` 且目标为 NTS：`?` 路径可直接交给 CreateDirectoryW（Win32 规范化后创建目标目录）；ZTS 下则失败。
4. 若目标为 ZTS 且 recursive=false：`?` 仍被拒（报 `No error`），同样改用 `#` 或改走 recursive=false + NTS。

## PoC

```php
<?php
// Windows 下的验证脚本
mkdir('E:/test/1.jpg?.../../1', 511, true);   // TS/NTS 均 Warning: mkdir(): Invalid path
mkdir('E:/test/1.jpg?.../../2', 511, false);  // NTS: 成功创建 E:/test/2；TS: Warning: mkdir(): No error（失败）
?>
```

```php
// WordPress 4.9.8 中（wp_mkdir_p 走 recursive=true）
mkdir('D:\phpStudy\PHPTutorial\WWW\wordpress-4.9.8/wp-content/uploads/2019/02/admin.jpeg?.../../../1', 511, true);  // 无法生成（Invalid path）
mkdir('D:\phpStudy\PHPTutorial\WWW\wordpress-4.9.8/wp-content/uploads/2019/02/admin.jpeg?.../../../2', 511, false); // NTS 下可以生成
```

```c
/* virtual_file_ex() 里的 Windows 专用检查（命中即返回失败） */
#ifdef ZEND_WIN32
    if (memchr(resolved_path, '*', path_length) || memchr(resolved_path, '?', path_length)) {
        return 1;
    }
#endif
```

```c
/* zend_virtual_cwd.h：ZTS 才定义 VIRTUAL_DIR，决定 VCWD_MKDIR 走 virtual_mkdir 还是 CreateDirectoryW */
#ifdef ZTS
#define VIRTUAL_DIR
#endif
```

## 变体与关联

- 关联：[[web-php-wordpress-wp-crop-image-meta-path-traversal-lfi-rce]]（WordPress 图像裁剪路径穿越 RCE，其 `_wp_attached_file` payload `evil.jpg?/../../...` 在 Windows + recursive=true 下会撞上本卡的 `Invalid path`，需用 `#` 替代 `?` 或走 Linux 目标）。
- 关联：[[web-php-open-basedir-bypass-getcwd-race]]（同为 ZTS 下 `VCWD_*` 宏/虚拟 cwd 行为的利用面）。
- 关联：[[web-php-param-name-leading-space-parser-differential]]（PHP 解析/校验差异类绕过）。
- 变体：`*` 与 `?` 一样被 `virtual_file_ex` 拒绝；`#` 在 Windows 文件名中合法且不在这两个检查字符内，可作“占位”组件再由后面的 `..` 抵消。
- 边界：Linux 下 `VCWD_MKDIR` 走系统 `mkdir`，`*`/`?` 检查只在 `#ifdef ZEND_WIN32` 内，不适用；PHP 版本/构建不同（ZTS/NTS）行为不同，复现前先确认 Thread Safety。

## 检测与防御

- 防御：上传文件名/路径做规范化与字符白名单，拒绝 `?`、`*`、`#`、`../` 等；不要依赖 Windows/PHP 的“路径校验”来拦穿越；关键目录使用 `open_basedir` 与只读挂载。
- 检测：日志中出现含 `?`/`*`/`#` 且带 `../` 的 mkdir/路径参数；Windows 站点 uploads/主题目录外被新建目录；复现 WordPress 图像 RCE 的请求特征（`_wp_attached_file` 含 `?`/`#` 与 `..`）。
- 加固：升级 WordPress 到修复版本；限制低权用户的裁剪/编辑能力；剥离上传图片 EXIF。
