---
id: web-php-deserialization-stored-db-url-sync-task-phar-trigger
title: 存储型/二次 phar 触发：可控 URL 先经业务入库，后台同步任务出库后传入 file_get_contents 完成反序列化
type: scenario
domain: web
path: web/php/deserialization
technique: stored-second-order-phar-trigger
tags:
- php
- phar
- deserialization
- second-order
- stored
- source-audit
- file-operation
severity: high
confidence: medium
cve: []
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1228
  verified_at: '2026-12-14T07:11:22+08:00'
  notes: 已对照原文核对：本卡为从原文提炼的存储型二次phar触发审计模式，入库点_WXConnect Cookie到users_weixin.headimgurl、消费点synch_img_action经associate_remote_avatar到file_get_contents(phar://)与原文一致；与既有直接参数触发卡web-php-deserialization-phar-read-uploaded-image-pop-chain的触发来源和时机不同，非重复；无明确受影响版本区间故未设置；未执行PoC
url: /docs/web/php/deserialization/web-php-deserialization-stored-db-url-sync-task-phar-trigger/
draft: false
kb_aliases:
- 二次 phar 反序列化
- 存储型 phar
- 入库出库触发 phar
- 数据库字段触发 phar
- 同步任务 phar 触发
- headimgurl phar
---

# 一句话结论

当应用没有当次请求可控的 `unserialize`/文件函数参数时，phar 反序列化仍可通过二次数据流成立：攻击者先把 `phar://` 字符串写入数据库（如 URL、头像、外链字段），后台同步、定时任务或另一功能再把该字段从库中取出交给 `file_get_contents` 等文件函数，phar 元数据在出库消费点被反序列化。

# 原理

- `phar://` 的元数据反序列化发生在文件函数真正打开流时，而不是字符串写入/存储时；写入端"只是存个字符串"是安全假象。
- 数据经数据库中转后，污点从"请求参数"变为"库内数据"，常规入库过滤/输出编码不会去除 `phar://` 包装器；消费端若把库内数据视为可信、不做协议校验，就会打开 phar 流。
- 审计方法：取"用户可控字段的写入接口"与"从同一字段读出的后台任务/异步接口"的交集，再确认出库值进入文件操作函数（`file_get_contents`、`fopen`、`is_file`、`file_exists`、`getimagesize` 等）。

# 触发条件

- 存在把用户可控 URL/路径写入库表的接口（注册资料、第三方账号绑定、收藏/抓取、图片外链等）。
- 存在从库中读该字段并调用文件函数的代码路径，且攻击者可访问该接口或能等待定时任务执行。
- 应用允许 `phar://`（PHP 默认），攻击者可上传/放置恶意 phar 文件并获知其路径。

# 利用步骤

1. 审计写出点：搜索用户输入进入 insert/update 的 URL/路径字段。
2. 审计消费点：搜索同一字段在后台任务、同步/抓取接口中是否进入文件函数。
3. 上传 GIF 伪装 phar，metadata 放入目标 POP 链对象。
4. 通过写出接口把 `phar://<路径>` 存入字段。
5. 触发消费点，完成反序列化与链执行。

# PoC

无通用 PoC；实例见 [[web-php-deserialization-wecenter-headimgurl-phar-awsmodel-sql-upload-rce]]（`_WXConnect` Cookie → `users_weixin.headimgurl` 入库 → 同步接口 `file_get_contents(phar://)`）。

# 变体与关联

- 消费点常同时是 URL 抓取点（SSRF）：外链抓取函数兼具 SSRF 与 phar 触发能力。
- 与直接参数触发的区别仅在污点来源与触发时机，sink 与 phar 伪装技巧相同：[[web-php-deserialization-phar-read-uploaded-image-pop-chain]]、[[web-php-deserialization-phar-gif8-stub-inner-php-suffix-bypass]]。

# 检测与防御

- 文件函数参数统一走协议白名单，库内数据同样不可信。
- 在 URL 字段写入与读取两侧校验 scheme，禁止 `phar://`、`php://` 等包装器进入文件函数。
- 监控库字段中出现 `phar://` 及异常文件函数访问。
