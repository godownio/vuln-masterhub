---
id: web-php-missing-exit-installer-lock-reinstall
title: 安装锁校验只弹窗/跳转不 exit：FengCms、Simple-Log 判断已安装后逻辑继续往下走，仍可重装重置站点
type: scenario
domain: web
path: web/php
technique: installer-installed-check-missing-exit-reinstall
tags:
- php
- cms
- installer
- missing-exit
- reinstall
- auth-bypass
cve: []
severity: high
confidence: medium
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: FengCms 1.32；Simple-Log 1.6
status: verified
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:55:25+08:00'
  notes: 已对照原文与图片核对 FengCms/Simple-Log 已安装判断缺 exit；未实测重装
url: /docs/web/php/web-php-missing-exit-installer-lock-reinstall/
draft: false
kb_aliases:
- 重装漏洞
- 未 exit 逻辑继续
- install/index.php 重装
- INSTALL 文件校验绕过
- FengCms 重装
- Simple-Log 重装
---

## 一句话结论

安装程序检测到「已安装」后只输出 `alert`/`header('Location: ../index.php')` 而没有 `exit`/`die`，程序流程继续进入 `switch($_GET['step'])` 安装步骤。攻击者直接访问 `install/index.php?step=...` 即可重跑安装流程，重建数据库/覆盖管理员账号，接管站点。

## 原理

- PHP 中的 `header('Location: ...')` 只是向客户端发送响应头，不会终止脚本；`echo '<script>alert(...)</script>'` 同样只影响页面。只有 `exit`/`die` 才会中断。
- 安装程序典型的判断结构：
  `if (file_exists('INSTALL')) { echo '<script>alert("系统已安装…")</script>'; header('location: ../index.php'); } switch($_GET['step']) { ... 继续安装 ... }`
  判断块执行完后没有退出，后续安装逻辑照常执行。
- Simple-Log 一类用锁变量：`if ($install_lock && $setup != 'finish') { header('location: ../index.php'); }` 之后仍继续渲染/处理安装表单，POST `setup` 参数即可走安装流程。
- 重装后可重新写入数据库配置、创建/重置管理员，从而实现未授权接管；原有数据也可能被覆盖（破坏性风险）。

## 触发条件

- 目标站点存在残留 `install/` 目录且安装程序仍在。
- 已安装判断分支缺少 `exit`/`die`，或判断依赖可绕过的锁文件/变量。
- 安装程序允许直接访问 step/setup 参数。

## 利用步骤

1. 访问 `/install/index.php`，观察到「已安装」提示但页面/请求未结束（或直接带 `?step=1`、POST `setup=...`）。
2. 按向导重新提交数据库与管理员信息（或使用默认值）。
3. 安装完成后用新管理员登录，或利用重装写入的配置接管。

## PoC

```php
// 触发代码形态（已安装分支未 exit）
if (file_exists(ROOT_PATH . '/upload/INSTALL')) {
    echo '<script>alert("系统已安装")</script>';
    echo '<meta http-equiv="refresh" content="0;url=/">';
}
switch ($_GET['step']) {        // 仍然继续执行
    case '1': include ABS_PATH . '/step/step1.php'; break;
    ...
}
```

```http
GET /install/index.php?step=2 HTTP/1.1
Host: target
```

## 变体与关联

- 变体：`header` 后无 exit、`ShowMsg`/`redirect` 封装函数内部未 exit、锁文件路径可预测/可删除（若能删除 INSTALL 文件则更直接）。
- 关联：TestLink 等「install 目录未删除」重装风险；后台初始化接口未校验已初始化状态。
- 边界：安装锁判断后 `exit`、安装目录被删除、或 Web 服务器限制 install 目录访问时失效。

## 检测与防御

- 检测：站点存在可访问的 `install/`；已安装环境访问 install 仍返回向导页面；安装判断后出现 setp/step 参数处理。
- 防御：安装完成后删除 install 目录或整个安装入口；判断分支后立即 `exit`；安装程序检查已存在配置文件/锁文件时在入口统一终止；管理员初始化加一次性 token。
