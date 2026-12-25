---
id: web-php-deserialization-magento-wysiwyg-directive-phar-getimagesize
title: Magento 后台 WYSIWYG 图片控制器 ___directive 参数解码后进 image adapter open() → getimagesize 触发 phar:// 反序列化 RCE
type: scenario
domain: web
path: web/php/deserialization
technique: magento-wysiwyg-directive-phar-getimagesize-deserialization
tags:
- php
- magento
- deserialization
- phar
- getimagesize
- rce
- wysiwyg
affected_versions: Magento 2.3 <= 2.3.1、2.2 <= 2.2.8、2.1 <= 2.1.17（修复 2.3.2 / 2.2.9 / 2.1.18）
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T11:08:23+08:00'
  notes: 已对照原文核对；execute() 中 ___directive → urlDecoder->decode → AdapterFactory->create()->open() → getimagesize 的源码片段与原文一致，phar:// 触发 PHP object injection→RCE 说明与原文一致；affected_versions 与原文影响表一致；卡片中 PHP 8.0 后 phar metadata 不再自动反序列化为通用背景补充；dedup 除自身外全 new（同类 getimagesize phar 均为其它产品/入口），理由成立；无 sources 字段、无 CTF/比赛名。
url: /docs/web/php/deserialization/web-php-deserialization-magento-wysiwyg-directive-phar-getimagesize/
draft: false
kb_aliases:
- Magento phar 反序列化
- Magento WYSIWYG ___directive
- Magento 后台 RCE
- image adapter open getimagesize phar
- Magento 组合拳 RCE
---

## 一句话结论

Magento 后台 WYSIWYG 富文本编辑器的图片处理控制器把 POST 参数 `___directive` 用 `urlDecoder->decode()` 解码后，作为图片路径传给 image AdapterFactory 创建的 adapter 的 `open($imagePath)`；`open()` 内部对路径调用 `getimagesize()`，而 PHP 的 `phar://` 流包装器会在访问 phar 时反序列化其 metadata——把 `phar://…` 塞进 `___directive` 即可触发 PHP object injection，经 POP 链升级为 RCE。

## 原理

- **入口代码**（WYSIWYG 图片处理控制器的 execute()）：
  ```php
  $directive = $this->getRequest()->getParam('___directive');
  $directive = $this->urlDecoder->decode($directive);
  // …
  $image = $this->_objectManager->get(\Magento\Framework\Image\AdapterFactory::class)->create();
  $image->open($imagePath);
  ```
  `___directive` 是 WYSIWYG 指令（base64/URL 编码的 JSON）的承载参数，解码后其中的图片路径流入 `$imagePath`。
- **sink：getimagesize + phar://**：image adapter 的 `open()` 内部调用 `getimagesize($imagePath)` 之类文件函数；PHP 的文件函数支持 `phar://` 包装器（该时代 PHP < 8.0 上访问 phar 会读取并**反序列化** phar 里的 metadata），触发 attacker 构造的 PHP 对象反序列化（PHP object injection）。
- **POP 链**：Magento 存在大量可用的反序列化 gadget（RIPSTECH 之前已公开 Magento 的 PHP object injection / 反序列化链研究），借此可在 getimagesize 触发时变成 RCE，进而接管服务器 / 重定向支付等。
- **组合拳**：该 RCE 需要管理员权限的后台访问；原文用「存储型 XSS（取消订单备注）劫持管理员会话」+ 本文 phar 反序列化串成未授权到 RCE 的完整链。
- 判定目标是否可利用：商品/站点使用 Authorize.Net 模块者常见（XSS 段），phar 段则看 WYSIWYG 图片接口/后台可达性。

## 触发条件

- Magento 受影响版本：2.3 ≤ 2.3.1、2.2 ≤ 2.2.8、2.1 ≤ 2.1.17（修复 2.3.2 / 2.2.9 / 2.1.18）。
- 攻击者拥有管理员后台会话（原文先经 XSS 劫持会话）；可访问 WYSIWYG 图片处理控制器。
- 目标 PHP 版本允许 phar 反序列化（约 PHP 8.0 之前），且存在可用的 POP 链；能构造/放置一个含 metadata 的 phar 文件并用 `phar://` 指到它（如上传的图片文件里嵌 phar 结构）。

## 利用步骤

1. 取得管理员会话（原文：存储型 XSS 劫持）。
2. 找到 WYSIWYG 编辑器图片处理接口（上传/处理图片的控制器，接收 `___directive`）。
3. 构造编码后的 directive：把图片路径改为 `phar://<可控文件路径>`（directive 原为编码 JSON，按接口格式编码后放 `___directive`）。
4. 提交 POST → `urlDecoder->decode` → image adapter `open()` → `getimagesize('phar://...')` 触发 phar metadata 反序列化 → 执行 POP 链 → RCE。
5. 接管服务器：重定向支付、窃取客户银行卡数据等（原文所述后果）。

## PoC

```text
POST /admin/…（WYSIWYG 图片处理控制器）
Content-Type: application/x-www-form-urlencoded

___directive=<urlencode 后的 directive，其中 image path = phar:///…/xxx.jpg>
```

关键 sink 片段：

```php
$directive = $this->getRequest()->getParam('___directive');
$directive = $this->urlDecoder->decode($directive);
$image = $this->_objectManager->get(\Magento\Framework\Image\AdapterFactory::class)->create();
$image->open($imagePath);   // -> getimagesize($imagePath) -> phar:// 反序列化
```

## 变体与关联

- 关联（同一组合链的上一环）：[[web-php-magento-escapehtmlwithlinks-vsprintf-placeholder-xss]]（未授权存储型 XSS 劫持管理员会话）。
- 同类 sink：[[web-php-deserialization-phar-upload-jpg-wakeup-eval]]、[[web-php-deserialization-phar-read-uploaded-image-pop-chain]] 等（getimagesize phar 触发 + 上传 phar 文件）；[[web-php-deserialization-fileowner-phar-trigger-photogallery]]。
- 边界：PHP 8.0+ 已对 phar metadata 反序列化作废（不再自动 unserialize）；无可用 POP 链或无法放置 phar 文件时只有 object injection 不落地 RCE。

## 检测与防御

- 升级 2.3.2 / 2.2.9 / 2.1.18。
- 防御：对图片路径做白名单/禁止 phar:// 等包装器；`___directive` 解码后的路径做 realpath 校验；升级 PHP 到 8.x；后台 2FA/会话防护降低 XSS 劫持风险；WYSIWYG 图片接口鉴权与参数收敛。
- 检测：后台请求中 `___directive` 解码后含 `phar://`；getimagesize/open 调用异常路径；phar 文件出现。
