---
id: web-php-file-inclusion-tpshop-supplier-delivery-print-template-fetch-lfi-rce
title: TPshop 供应商后台 delivery_print 的 template 参数直入 ThinkPHP fetch()：模板名可控导致本地文件包含，配合头像上传图片马 RCE
type: scenario
domain: web
path: web/php/file-inclusion
technique: tpshop-supplier-template-fetch-lfi-rce
tags:
- php
- thinkphp
- tpshop
- file-inclusion
- template
- fetch
- rce
- image-upload
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1251
  verified_at: '2026-12-14T13:27:17+08:00'
  notes: 已对照原文与全部10张图片核对：delivery_print 中 I('template','print') 直入 fetch()，template=1 报错路径 ./application/supplier/view/order/1.html、template=1.php 报错『模板文件不存在:1.php』、template=robots.txt 读出根目录文件，头像图片马 + &w=phpinfo(); 触发 phpinfo，修复补丁白名单 ['print','a','b','c'] 复测失效，均与原文一致。原文未标注 TPshop 版本，卡片未设 affected_versions。order_print 不可触发为原文结论。关联卡 CVE 引用与链接卡一致，原文无 CVE。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-tpshop-supplier-delivery-print-template-fetch-lfi-rce/
draft: false
kb_aliases:
- TPshop 模板包含
- delivery_print 文件包含
- TPshop 供应商 getshell
- fetch 模板参数包含
- 供应商后台权限提升
---

## 一句话结论

TPshop 供应商后台 `Order::delivery_print` 把用户可控的 `template` 参数直接传给 ThinkPHP 的 `fetch()`；当参数带扩展名时框架不再补全 view 目录和 `.html` 后缀，而是按给定相对路径读取并编译模板文件，因此可包含任意文件（如 `robots.txt`、上传的头像图片）；在头像上传处上传含一句话 PHP 的图片、再让 `template` 指向它，模板编译缓存被 include 时执行图片中的 PHP 代码，供应商低权限账号由此拿到服务器代码执行（权限提升）。

## 原理

- **Source**：`/Application/supplier/Controller/Order.php` 的 `delivery_print()` 中 `$template = I('template','print')`，默认 `print`，完全由请求参数控制；`order_print()` 中同样有 `$template = I('template','picing')`，但原文验证只有 `delivery_print` 能走到可利用点。
- **Sink**：`return $this->fetch($template);` 把参数交给 ThinkPHP 3.x 的模板层。`fetch()`/`parseTemplate()` 对模板名的解析规则是：不带扩展名时按「view 目录 + 模板名 + `.html`」补全（原文 `template=1` 报错路径为 `./application/supplier/view/order/1.html`）；带扩展名或带 `/` 时按给定相对路径直接读取（`template=1.php` 报错 `模板文件不存在:1.php`，`template=robots.txt` 直接读出根目录 robots.txt）。
- **为什么能 RCE**：ThinkPHP 模板引擎把读到的模板文件编译成 runtime 缓存 PHP 文件后 include；模板文件中的原生 `<?php ... ?>` 会原样进入缓存文件并被执行。上传头像图片时可在图片末尾追加一句话 PHP（原文 PoC 以 `w` 作为命令参数，`&w=phpinfo();` 触发 phpinfo），再用 `template` 包含该图片，即完成「图片马 → 模板包含 → 代码执行」。
- 供应商后台账号本身只有商品/订单等有限权限，代码执行落在 Web 服务器进程上，因此构成从供应商角色到服务器权限的提升。

## 触发条件

- 目标为 TPshop（ThinkPHP 3.x MVC 架构）且供应商后台 `supplier/order/delivery_print` 接口存在、未修复。
- 攻击者拥有供应商后台账号/会话（`admin_type=1` 等后台 Cookie），或该接口未授权可达。
- 上传头像/图片功能允许普通图片内容并保留原文件（图片末尾可追加 PHP 代码），且返回/可预测落盘路径。
- Web 进程对目标图片有读权限，`runtime` 目录可写（模板编译缓存）。

## 利用步骤

1. 登录供应商后台，确认 `delivery_print` 可达：`/supplier/order/delivery_print?template=1`，观察报错路径是否为 `./application/supplier/view/order/1.html`，确认模板名进入 `fetch()`。
2. 用 `template=robots.txt` 读取根目录文件，验证带扩展名时按相对路径直接包含（任意文件读取）。
3. 在用户资料头像上传处（`/Home/User/info.html`）上传一张内容末尾追加一句话 PHP 的图片，记录落盘相对路径（如 `public/upload/user/<uid>/head_pic/<md5>.png`）。
4. 请求 `delivery_print?template=<图片相对路径>&w=phpinfo();`，若返回 phpinfo 页面即代码执行成功；把 `w` 换成任意 PHP 代码/命令执行语句。
5. 进一步读取数据库配置、写入 webshell 或横向移动，完成权限提升。

## PoC

```http
GET /supplier/order/delivery_print?template=1 HTTP/1.1
Host: target

GET /supplier/order/delivery_print?template=robots.txt HTTP/1.1
Host: target

GET /supplier/order/delivery_print?template=public/upload/user/4575/head_pic/5989ee42cc5992e64a60c52b0cbb7602.png&w=phpinfo(); HTTP/1.1
Host: target
```

第三条返回 phpinfo 页面（原文实测），说明图片中的一句话 PHP 经模板编译执行；原文未贴出一句话完整代码，仅展示以 `w` 为参数触发 `phpinfo();`。

## 变体与关联

- `order_print()` 同样把 `template` 传入 `fetch()`，但原文验证因流程限制（无 append/前置校验）不可直接触发，可作为审计线索。
- 修复方式（原文补丁）：把 `template` 限制在 `['print','a','b','c']` 白名单内，非白名单值回退到 `fetch('print')`。
- 同类场景：ThinkPHP 5.0.x `view()` 模板路径可控包含图片马（CVE-2025-63888），见 [[web-php-file-inclusion-thinkphp-view-template]]；ThinkCMF fetch 内容 RCE 见 [[web-php-framework-thinkcmf-fetch-content-rce]]；TP3.2 display 空模板 → runtime 日志包含见 [[web-php-file-inclusion-thinkphp32-empty-display-runtime-log-include]]。
- 其他基于 ThinkPHP 的商城/后台若把模板名参数直传 `fetch()`/`display()`，同样可套用「先任意文件读确认、再图片马上传包含」的流程。

## 检测与防御

- 检测：`template` 参数出现 `.php`/`.txt`/`public/upload` 等扩展名或路径特征；同一供应商账号访问 `delivery_print` 后紧跟异常文件读取/命令执行；`runtime` 目录新增模板缓存文件；上传图片末尾出现 `<?php`、`eval`、`assert` 等代码特征。
- 防御：`template` 参数使用白名单（原文补丁思路）；不要将用户输入传给 `fetch()`/`display()`/`view()`；上传图片重编码去除附加数据、上传目录禁止脚本执行并移出 Web 根；升级/修补 TPshop；供应商后台会话最小权限，`runtime` 目录不可写或独立隔离。
