---
id: web-generic-sqli-xinhu-uploaw-upload-filename-unauth-insert
title: 信呼OA 前台未授权 SQL 注入：uploaw 上传类覆盖 initAction 去掉鉴权，上传文件名经 uploadback 拼进 insert
type: scenario
domain: web
path: web/generic/sqli
technique: xinhu-uploaw-upload-filename-unauth-insert-sqli
tags:
- sqli
- php
- xinhu
- oa
- unauth
- insert
- filename
- time-based-blind
- code-audit
- mysql
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1046
  verified_at: '2026-12-10T16:49:53+08:00'
  notes: 已对照原文与图01-05核对：uploawClassAction重写initAction仅display=false去掉apiAction鉴权、upfileAction前台可达、up返回oldfilename经uploadback进record拼接insert、文件名payload a,web=(select if(123=123,sleep(5),0))-- .png 与实测6801ms/4732ms及响应回显一致；dedup append_scenario的两个likely_duplicate为kqjcmd/openbase不同端点不同入口参数，dedup_review理由成立；原文未标注版本未设affected_versions；未复跑
url: /docs/web/generic/sqli/web-generic-sqli-xinhu-uploaw-upload-filename-unauth-insert/
draft: false
kb_aliases:
- 信呼OA 前台 SQL 注入
- uploawAction 未授权
- upfile 文件名注入
- uploadback insert 注入
- 覆盖 initAction 鉴权
- 信呼 OA 组合拳前台入口
---

## 一句话结论

信呼OA 的 `webmain/task/api/uploawAction.php` 继承 `apiAction` 时重写了 `initAction()`，只保留 `$this->display=false`，把父类的 token/在线状态校验整体覆盖掉；其 `upfileAction()` 因此无需登录即可处理 multipart 上传，文件名 `$_FILES['file']['name']` 经 `upfilechajian->up()` 原样带入返回数组的 `oldfilename`，再由 `downchajian->uploadback()` 放进 `insert` 的 `filename` 字段，最终 `record()` 直接拼接 SQL（`toaddval` 只加引号、不转义引号内容）。在文件名里闭合引号即可注入：原文用 `if(123=123,sleep(5),0)` 使请求延迟约 5 秒，验证了前台时间盲注。

## 原理

- **路由与鉴权覆盖**：入口 `index.php` 以 `m=uploaw|api&d=task&a=upfile` 定位到 `webmain/task/api/uploawAction.php`；`View.php` 按 `m` 实例化 `uploawClassAction` 并调用 `a` 对应的 `upfileAction`。该类的 `initAction()` 只设置 `display=false`，父类 `apiAction::initAction()` 中的 token 校验、`adminid` 在线检查、用户状态校验全部被跳过——前台即可调用。
- **文件名进入返回值**：`upfileAction()` 先 `c('upfile')` 加载上传插件，`up()` 从 `$_FILES['file']['name']` 取文件名并在成功落盘后返回数组，其中 `oldfilename` 就是原始文件名；随后 `c('down')->uploadback($upses)` 处理该数组。
- **进入 insert 拼接**：`uploadback()` 用 `oldfilename` 构造 `$arrs['filename']` 等字段，最后 `$this->db->record('{0}file', $arrs)`；`record()` 把数组逐字段拼成 `insert into xinhu_file set `filename`='<值>', ...`，`toaddval()` 只给值外层加引号，不做内容转义。
- **注入构造**：文件名设为 `a',web=(select if(123=123,sleep(5),0))-- .png`：第一个 `'` 闭合 `filename` 字符串，随后追加/覆盖列值，`-- ` 把剩余 SET 字段与文件名 `.png` 后缀注释掉。insert 语句无回显，采用时间盲注（或另行读取数据库表确认结果）。
- **追加 SET 列的利用价值**：注入不限于时间盲注，还可以追加 `filepath`/`fileext`/`filepathout` 等列，向 `xinhu_file` 表投毒一条可控文件记录，供同一系统的文件下载/保存接口做二次利用（见关联的二阶文件写入 RCE 卡）。
- **为什么是「组合拳」的入口**：该前台 SQLi 可用来盲注管理员账号/会话相关数据，取得后台权限后再打需要登录的后台接口；原文将前台 SQLi 与后台 RCE 组合，形成前台到 RCE 的完整链路。
- **根因**：子类重写 `initAction` 时漏掉父类鉴权逻辑，是「继承覆盖导致鉴权丢失」的典型；而 `record()/toaddval()` 的「加引号即安全」拼值方式是注入成立的直接原因。

## 触发条件

- 目标为存在 `uploawAction.php`（类 `uploawClassAction extends apiAction` 且重写 `initAction` 仅 `display=false`）的信呼OA 版本，`index.php` 的 `m=uploaw|api&d=task` 路由可达。
- 上传插件（`c('upfile')` 与 down 插件）存在，`UPDIR` 目录可写——上传成功才会走到 `uploadback()` 与数据库写入。
- 数据库为 MySQL；insert 无回显时可用 `sleep()` 做时间盲注。
- 仅限授权测试；线上利用需考虑上传目录清理与痕迹。

## 利用步骤

1. 确认匿名可达：发送 `POST /index.php?a=upfile&m=uploaw|api&d=task` 的 multipart 请求（字段名 `file`），不带任何登录 Cookie。
2. 构造恶意文件名：`a',web=(select if(123=123,sleep(5),0))-- .png`，文件内容任意小字节。
3. 观察响应时间：条件为真时延迟约 5 秒（原文两次实测约 6.8s / 4.7s，对应 sleep 5/3）；换成 `if(ascii(substr((select database()),1,1))>N,sleep(3),0)` 逐字符提取数据。
4. 提取管理员账号/凭据相关表数据，取得后台会话；或直接利用追加 SET 列投毒 `xinhu_file` 记录（见关联卡）为后台文件写入 RCE 铺路。
5. 测试完成后清理上传文件与新增记录。

## PoC

```http
POST /index.php?a=upfile&m=uploaw|api&d=task HTTP/1.1
Host: target
X-Requested-With: XMLHttpRequest
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryitXo7nCpRwksqD9i

------WebKitFormBoundaryitXo7nCpRwksqD9i
Content-Disposition: form-data; name="file"; filename="a',web=(select if(123=123,sleep(5),0))-- .png"

123
------WebKitFormBoundaryitXo7nCpRwksqD9i--
```

响应体回显的 `filename` 与注入串一致，且响应耗时随 `sleep` 秒数变化即确认注入；原文响应约 6.8s（sleep 5）与 4.7s（sleep 3）。未在本机复跑。

## 变体与关联

- 同系统的 insert 拼接注入（后台 getmfilv 的 fname base64 变体）：[[web-generic-sqli-xinhu-getmfilv-fname-base64-insert]]；后台 base64 绕过全局过滤的注入：[[web-generic-sqli-xinhu-base64-filter-bypass-admin-actions]]。
- 本注入追加 SET 列投毒文件记录、接二阶文件写入 RCE：[[web-php-rce-xinhu-getmfilv-file-record-createtxt-php]]。
- 同系统鉴权覆盖/继承类问题：[[web-generic-auth-xinhu-logincheck-empty-inheritance-bypass]]。
- 变体：用布尔/报错盲注替代时间盲注；`-- ` 换成 `#`；上传插件对文件名做特殊处理时可在 multipart 头里尝试多种 filename 编码。
- 边界：目标类未重写 `initAction`（保留 token 校验）、上传插件缺失或目录不可写、`record()` 改为参数化或在文件名上做了转义时，注入不成立。

## 检测与防御

- 检测：multipart 文件名或上传相关参数中出现 `'`、`--`、`#`、`sleep(`、子查询关键字；同一来源高频匿名调用 `uploaw`/`upfile` 路由；响应耗时与 `sleep` 秒数吻合；`xinhu_file` 表出现异常文件名或非预期列值。
- 防御：子类重写 `initAction` 时必须显式调用父类鉴权或复用统一鉴权中间件，不能以空实现覆盖；`record()/toaddval()` 改为参数化查询/预处理，禁止“加引号即安全”；multipart 文件名做字符白名单与长度限制；上传接口限速、鉴权与目录不可执行。
