---
id: web-generic-auth-cms-reinstall-install-lock-check-patterns
title: CMS 重装漏洞的四种安装锁判断缺陷与利用：不判锁 / header 未 exit / 只判 step1 / 开头 exit 需删改锁文件（5isns 案例）
type: scenario
domain: web
path: web/generic/auth
technique: cms-reinstall-install-lock-check-patterns
tags:
- php
- cms
- reinstall
- install-lock
- code-audit
- auth-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1289
  verified_at: '2026-12-15T05:18:56+08:00'
  notes: 已对照原文核对：四类安装锁判断缺陷与 5isns install/index.php 片段（DEBUG=2 使 is_file(...) AND DEBUG!=2 恒假）与原文一致；原文未给完整 PoC/复现，属审计模式总结+代码案例；原文未标注版本，未设 affected_versions；未本地复现。
url: /docs/web/generic/auth/web-generic-auth-cms-reinstall-install-lock-check-patterns/
draft: false
kb_aliases:
- 重装漏洞
- CMS 重装 getshell
- 安装锁 install.lock
- install/index.php 重装
- 安装向导 未删除
- 5isns 重装
---

## 一句话结论

CMS 的安装向导（install/index.php）在“已安装”判断上常见四类缺陷导致**重装漏洞**：① 根本不判断安装锁；② 判断了锁但只用 `header('Location: ...')` 不 `exit/die`（PHP 继续执行）；③ 只在第一步（step1）判断，可直接访问 step2/3/4 跳过；④ 开头就判断并 exit，但可用任意文件删除/改写锁文件绕过。触发重装后可“安装时写配置文件 getshell”或“重装写入新管理员后登录后台 getshell”。示例：5isns 的 install/index.php 用 `is_file(ROOT_PATH.'/data/config/db.php') AND DEBUG != 2 AND message(0, jump('安装向导', '../'));` 判已安装，但文件开头 `define('DEBUG', 2)` 让 `DEBUG != 2` 恒 false → 短路不判，且安装文件不自删，重装漏洞成立。

## 原理

- **重装的本质**：安装向导可再次被运行 → 重新写入配置（数据库连接、站点参数）与管理员账号；攻击者把数据库指向自己的库或写入恶意配置内容即可 getshell / 重置管理员。
- **四种判断缺陷（原文总结）**：
  1. 未判断安装锁（锁/已安装标志）就进入安装程序；
  2. 判断了锁但只用 `header("Location: ...")` 跳转，没有 `exit/die`——客户端虽跳转但 PHP 仍把安装逻辑跑完；
  3. 只在某个 step（如 step1）判断锁，安装流程是多步分开的，可直接请求 step2/3/4；
  4. 开头判断并 `exit/die`：需先通过“删除文件”或“修改文件内容”类漏洞处理锁文件（组合拳，不算单纯重装）。
- **5isns 案例代码**（install/index.php）：
  ```php
  define('DEBUG', 2);
  define('ROOT_PATH', substr(dirname(__FILE__), 0, -7));
  ...
  $action = param('action');
  is_file(ROOT_PATH.'/data/config/db.php') AND DEBUG != 2 AND message(0, jump('安装向导', '../'));
  ```
  文件开头 `DEBUG=2`，故 `DEBUG != 2` 为 false，整个 AND 恒 false → 不检查 `db.php` 是否存在；安装文件又不会自删除 → 重装。
- **重装能干什么**：1) 安装时写入配置文件 getshell；2) 重装后登录后台 getshell。
- **审计方法**：从入口/安装文件入手，看已安装时的判断语句（`is_file`/`file_exists` 锁文件、`DEBUG` 常量、`header` 后是否 exit、是否分步），以及锁文件能否被删/改。

## 触发条件

- 目标 CMS 的安装目录/安装向导仍存在且可访问（安装完成后未删除或未加保护）。
- 判断逻辑符合四类缺陷之一（或可用文件删除/改写绕过）。
- 安装流程能写入配置或建立管理员；数据库连接可达（攻击者可自建库或走已有库）。

## 利用步骤

1. 找 `install/`/`setup/` 目录与安装入口（常见 `index.php`、`install.php`）。
2. 读安装向导代码确认“已安装”判断方式，对应四类之一。
3. 直接访问安装向导（或跳步）跑完安装，数据库指向攻击者可控实例、配置/管理员重置。
4. 按“写配置 getshell”或“用新管理员登录后台再 getshell”。
5. 若锁文件阻止（第 4 类）：先用删除/改写漏洞处理锁文件再重装。

## PoC

无完整 PoC（原文只给 5isns 的判断代码与 4 类缺陷总结）；检查要点：

```php
// 缺陷示例：DEBUG 常量让判断短路
define('DEBUG', 2);
is_file(ROOT_PATH.'/data/config/db.php') AND DEBUG != 2 AND message(0, jump('安装向导', '../'));

// 缺陷示例：header 后未 exit
if(file_exists('install.lock')) { header('Location: /'); }
// ... 仍然继续执行安装逻辑
```

## 变体与关联

- 既有重装卡：[[web-generic-auth-oa-setup-unauth-reinstall-admin-password]]、[[web-generic-auth-testlink-default-admin-install-dir-reinstall]]。
- 配合任意文件删除：[[web-generic-file-inclusion-yxcms-oldheadpic-unlink-path-traversal]]（删安装锁 → 重装）。
- 边界：安装目录被删/加了 .htaccess 限制、锁判断严格且不可删改、安装程序自己做事务回滚/需旧密码验证时失效。

## 检测与防御

- 修复：安装完成后删除 install 目录或在安装前用 `exit/die` 严格判锁（并检查文件内容）；多步安装每步都鉴权；安装脚本自删除。
- 检测：已安装站点再次访问 install 路径/设置新管理员/改数据库配置。
- 防御：生产环境部署时移除安装目录；对 install 目录 403；配置目录只读。
