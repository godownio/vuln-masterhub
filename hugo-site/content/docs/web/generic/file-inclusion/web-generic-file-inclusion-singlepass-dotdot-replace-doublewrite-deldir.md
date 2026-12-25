---
id: web-generic-file-inclusion-singlepass-dotdot-replace-doublewrite-deldir
title: 单次 str_replace("../","") 双写绕过：.../...// 还原 ../，后台 delDir 递归删除任意目录
type: scenario
domain: web
path: web/generic/file-inclusion
technique: singlepass-dotdot-replacement-doublewrite-delDir-traversal
tags:
- php
- path-traversal
- delete
- filter-bypass
- double-write
- cms
- directory
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V992
  verified_at: '2026-11-21T18:07:15+08:00'
  notes: 已对照原文核对：a_modsx.php t=delfile 分支 delDir 拼接、img16 中 str_replace 替换为空串、.../...// 双写后经单次非重叠替换还原 ../（按字符逐位推演成立）、POC 与 img17 删除成功弹窗一致；修正卡片两处：mcms 关联链接实为 web-generic-file-inclusion-mcms-template-delete-traversal，实测表述改为本地测试实例未在官网验证。dedup 与 clearcache/go-newreplacer/yuyuecms/wuzhicms/dedecms 均非同一条链。原文未写受影响版本区间，未设 affected_versions。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-singlepass-dotdot-replace-doublewrite-deldir/
draft: false
kb_aliases:
- '.../...// 绕过'
- str_replace ../ 单次替换
- delDir 任意目录删除
- 模块卸载 目录穿越
- 双写 ../ 过滤绕过
- UsualToolCMS 目录删除
---

## 一句话结论

CMS 后台「模块卸载」把 `id` 拼进 `delDir("../modules/".$id)` 递归删除目录，过滤用 `str_replace("../","",$_GET["id"])` 只做一次非递归替换——提交 `id=.../...//images` 时两个非重叠的 `../` 被吃掉、剩余碎片重新拼成 `../images`，最终路径 `../modules/../images` 穿越回站点根并递归删除 `images` 目录，实现任意可写目录的删除。

## 原理

- **单次替换不递归**：`str_replace("../","",$s)` 从左到右扫描原串，命中 `../` 就替换为空并从替换点之后继续，不会对替换后新拼出的文本再次匹配。`.../...//` 的字符为 `. . . / . . . / /`：第一次命中第 2–4 字符的 `../` 删除后剩 `.`，继续扫描又命中后面的 `../` 删除后剩 `.` 与 `/`，残留拼起来正是 `../`。
- **过滤后直接进文件操作**：`a_modsx.php` 的 `t=delfile` 分支为 `if($do!=="z"){ delDir("../modules/".$id); }`，`$id` 只经过上述单次替换 + `sqlcheck`（SQL 关键字过滤，对路径无效），随后作为相对路径交给递归删除函数 `delDir`。
- **路径穿越成立**：基础目录是 `cmsadmin/../modules/`（即站点根下的 `modules`），`id` 还原出 `../images` 后最终路径为 `cmsadmin/../modules/../images`，规范化后就是站点根的 `images` 目录；删除目标不限于 `modules` 子目录，凡 Web 进程有删除权限的目录均可命中。
- **为什么双写能稳定命中**：每一级穿越都写成 `.../...//`（或等价的 `..././`）即可；过滤只认字面量 `../`，对替换后重新出现的 `../` 无效。
- **影响**：`delDir` 递归删除目录内容，属破坏性任意目录删除（站点资源/上传目录/配置目录），可导致业务数据丢失与站点不可用；原文在演示站实测删除 `images` 目录后网站文件夹中该目录消失。

## 触发条件

- 后台存在按用户输入拼接路径的目录删除功能（如模块卸载/主题删除/缓存清理），且底层为递归删除。
- 过滤是「把 `../` 替换为空/删除」的一次性实现（`str_replace` 只调一次、单次 `Replace`、`NewReplacer` 等），且之后没有 `realpath`/白名单/规范化二次校验。
- 攻击者拥有后台会话或该接口未授权可访问；Web 进程对目标目录有删除权限。
- 目标目录路径可猜（站点根下的 `images`、`uploads`、`runtime`、`config` 等）或可枚举。

## 利用步骤

1. 定位后台删除入口，阅读过滤代码确认 `../` 被单次替换为空、结果直接拼进删除路径。
2. 构造双写：把每一级 `../` 写成 `.../...//`（或 `..././`），例如 `id=.../...//images`。
3. 发送请求：`GET /cmsadmin/a_modsx.php?t=delfile&id=.../...//images`（同时满足 `$do!=="z"` 等前置分支）。
4. 页面返回「模块卸载成功!」后检查站点对应目录是否被删除；如需多级穿越，重复拼接 `.../...//`。
5. 先删除无关目录做验证，避免直接破坏生产数据；删除后目录不可恢复，操作前确认授权与影响。

## PoC

```http
GET /demo/cmsadmin/a_modsx.php?t=delfile&id=.../...//images HTTP/1.1
Host: cms.example.com
Cookie: <后台会话>
```

```php
// 原文漏洞代码（简化）
if ($t == "delfile") {
    if ($do !== "z") {
        delDir("../modules/" . $id);   // 递归删除
    }
    echo "<script>alert('模块卸载成功!');...</script>";
}
// 过滤
$id = UsualToolCMS::sqlcheck(str_replace("../", "", $_GET["id"]));
```

原文在本地测试实例（192.168.119.128，原文说明因影响较大未在官网验证）实测删除成功（弹窗「模块卸载成功!」，随后网站文件夹中 `images` 目录消失）。

## 变体与关联

- 双写形态：`.../...//`、`..././` 都能在单次替换后还原 `../`；多级穿越逐级重复即可。
- 过滤实现变体：Go 的 `strings.NewReplacer("../","")`、单次 `strings.Replace` 同理，见 [[web-generic-file-inclusion-go-newreplacer-dotdot-doublewrite-bypass]]（同绕过机制、文件读取 sink）。
- 同 sink 关联：[[web-php-xdcms-data-delete-path-traversal-unlink-dir]]、[[web-generic-file-inclusion-yuyuecms-deltheme-name-traversal-directory-delete]]、[[web-generic-file-inclusion-mcms-template-delete-traversal]] 等均为后台目录删除未校验（多为直接 `../` 或其它绕过）；本卡独特点是「单次替换 + `.../...//` 双写」把过滤后的字符串还原成穿越路径。
- 边界：过滤改为递归替换（循环执行到不再变化）或 `realpath` + 前缀白名单校验后失效；删除函数只删文件不递归时影响面缩小；Web 进程无权限或目录属主不同则失败。

## 检测与防御

- 检测：请求参数出现 `.../...//`、`..././`、连续 `../` 变体；后台删除接口被高频调用；文件系统监控大量 unlink/rmdir 与目录消失；Web 日志出现异常删除路径。
- 防御：删除路径用白名单目录 + `realpath` 规范化后校验前缀，只允许操作预期子目录；拒绝任何规范化后仍含 `..` 的路径；不要用单次字符串替换实现路径过滤（应递归/规范化处理）；后台删除加二次确认与权限控制；重要目录备份与只读挂载。
