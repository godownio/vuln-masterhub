---
id: web-generic-file-upload-random-filename-db-path-sqli-read
title: 后台上传任意后缀但文件名 time+rand 随机且路径入库：用已有 SQLi 查库回读上传路径 getshell
type: scenario
domain: web
path: web/generic/file-upload
technique: upload-random-filename-db-path-recovery
tags:
- php
- file-upload
- thinkphp
- sqli
- random-filename
- webshell
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V976
  verified_at: '2026-11-20T21:01:48+08:00'
  notes: 已对照原文与 11/11 图核对：uploadPic 用 end(explode('.',name)) 取后缀不校验、落盘名 time().rand(1000,9999).ext、路径写 login_pic 表（M('login_pic')->add）、ManageAction extends BaseAction 需登录（图 06/08 源码一致）；SQLi 盲注获取低权账号（图 03/04）、冰蝎连接 shell（图 07）均与原文一致；图 09-11 的 fuzz 未授权 upload 控制器仅作变体引用未纳入正文主张；PoC 未执行。
url: /docs/web/generic/file-upload/web-generic-file-upload-random-filename-db-path-sqli-read/
draft: false
kb_aliases:
- 随机文件名上传
- 上传路径入库
- time().rand 文件名爆破
- 查库取 shell 路径
- TP3 后台上传
---

## 一句话结论

后台上传点只按原始文件名取后缀、不校验扩展名，但落盘名是 `time().rand(1000,9999).<原后缀>` 的随机名且完整路径被插入数据库；攻击者（用已获得的 SQLi 拿到低权账号）上传 `shell.php` 后，直接查 `login_pic` 表最新记录的 `pic_path` 即得上传路径，访问即 getshell——随机文件名并不能保护“路径可被读出”的上传。

## 原理

- 上传方法 `uploadPic()` 用 `end(explode(".", $_FILES['pic']['name']))` 取原文件名最后一段作为后缀，无白名单/黑名单，任意 `.php` 可上传；服务端生成 `time().rand(1000,9999).".".ext` 作为落盘名并 `move_uploaded_file` 到 `./Uploads/images/login_pic/`。
- 随机名（秒级时间戳×10000 随机数）使直接猜测困难，但同一方法把路径写入数据库：`$data['pic_path'] = "/Uploads/images/login_pic/".$image_name; M("login_pic")->add($data);`。
- 攻击者已有 SQLi（本例登录接口盲注泄漏低权账号），可 `select pic_path from login_pic order by addtime desc limit 1` 拿到刚上传文件的完整路径，随机性被数据库记录抵消。
- 上传方法处于继承 `BaseAction` 的控制器（需登录），但仍属“废弃未删除”的后台功能；低权账号即可访问。
- 为什么成立：安全设计把“文件名不可猜”当作保护，却把文件名/路径写入同一应用数据库，而数据库读能力已被 SQLi 破坏，保护失效。

## 触发条件

- 后台上传点无扩展名校验（或只取原后缀）、上传目录可被 Web 访问并解析 PHP。
- 落盘名为随机但完整路径写入数据库（或其他可读记录：日志、任务表等）。
- 攻击者持有可用的 SQLi/读库能力，或能通过管理后台查看记录；否则只能退回按时间+随机数爆破。
- 存在可登录的低权账号（可由 SQLi 泄漏）。

## 利用步骤

1. 用登录 SQLi 盲注获取低权账号并登录后台。
2. 全局搜索 `upload` 关键字，定位未删除的后台上传方法（本例 `Admin/Manage/uploadPic`，路由 `index.php/Admin/Manage/uploadPic`）。
3. 上传 `shell.php`（Content-Type 任意），确认返回“上传成功”。
4. 通过 SQLi 查询：`select pic_path from login_pic order by addtime desc limit 1`，得到如 `/Uploads/images/login_pic/15800000001234.php`。
5. 访问该路径执行命令；若数据库不可读，则按 `time()` 秒级窗口 + `rand(1000,9999)` 对刚上传的那一秒做一万次请求爆破文件名。

## PoC

```php
// 上传处理核心（原文）
$image_name = time() . rand(1000, 9999) . "." . end(explode(".", $_FILES['pic']['name']));
move_uploaded_file($_FILES['pic']['tmp_name'], './Uploads/images/login_pic/' . $image_name);
$data['pic_path'] = "/Uploads/images/login_pic/" . $image_name;
M("login_pic")->add($data);
```

```text
# 通过 SQLi 取回路径
select pic_path from login_pic order by addtime desc limit 1;
# 访问
GET /Uploads/images/login_pic/<time><rand>.php
```

## 变体与关联

- 无 SQLi 时按时间戳+随机数爆破文件名，见 [[web-generic-file-upload-blind-timestamp-filename-bruteforce]]。
- 上传点由路由 Fuzz 发现：TP3 路由 `index.php/<App>/<Controller>/<Method>`，对控制器/方法名做字典爆破可发现权限控制不严或遗留的 upload 方法（原文案例 2 即 fuzz 出 upload 控制器后 getshell）。
- 关联：[[web-generic-sqli-thinkphp3-array-exp-union-blacklist-bypass]]（本案 SQLi 链）、[[web-generic-file-upload-move-uploaded-file-trailing-dot]]（上传落盘名与校验名不一致的另一类）。

## 检测与防御

- 检测：后台上传接口出现 `.php` 等非图片后缀；短时间内同一账号上传后紧跟 `Uploads/` 路径访问；SQL 日志出现 `login_pic` 表查询。
- 防御：上传白名单 + 完整图片解码校验；落盘名随机但目录禁止脚本解析；删除废弃上传方法；上传记录的路径字段不应对注入可读（SQL 参数化）；上传目录与 Web 执行路径分离。
