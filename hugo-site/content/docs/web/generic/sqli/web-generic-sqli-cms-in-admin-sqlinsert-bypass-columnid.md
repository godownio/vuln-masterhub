---
id: web-generic-sqli-cms-in-admin-sqlinsert-bypass-columnid
title: CMS 后台入口 IN_ADMIN 使 daddslashes 跳过 sqlinsert 关键字过滤：留言/反馈模块 columnid 未加引号数值 SQL 注入
type: scenario
domain: web
path: web/generic/sqli
technique: cms-in-admin-sqlinsert-bypass-unquoted-columnid
tags:
- web
- sqli
- php
- cms
- unquoted-numeric
- blacklist-bypass
- filter-bypass
- time-blind
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1417
  verified_at: '2026-12-20T10:04:13+08:00'
  notes: 已对照原文与 3 张截图核对：IN_ADMIN 过滤降级、do* 包装方法、check_field 绕过、验证码时序与耗时（8743ms/27720ms）均一致；无未验证点
url: /docs/web/generic/sqli/web-generic-sqli-cms-in-admin-sqlinsert-bypass-columnid/
draft: false
kb_aliases:
- IN_ADMIN 绕过 sqlinsert
- daddslashes 分支 过滤降级
- columnid 未加引号注入
- domessage action=add
- do 前缀方法调度
- 验证码在 SQL 之后
---

## 一句话结论

PHP CMS 的全局过滤 `daddslashes()` 在未定义 `IN_ADMIN` 时才调用 `sqlinsert()`（关键字黑名单命中即把参数清空），而 `IN_ADMIN` 是在 `admin/index.php` 里定义的：从后台入口按 `m/n/c/a` 路由发起请求即可让 `sqlinsert` 被跳过、只剩 `addslashes`；此时留言/反馈模块的 `columnid = {$_M[form][id]}` 未加引号，`id=10 or sleep(...)` 直接注入。后台路由只允许调用 `do` 前缀方法，需用 `a=domessage/dofeedback&action=add` 的包装方法进入 `add()`，并用正常留言的 `para*` 字段通过 `check_field()`；留言模块的验证码校验在 SQL 之后，无需真实验证码，反馈模块则在查询前校验验证码且带 120 秒请求间隔限制。

## 原理

- **过滤降级（IN_ADMIN 分支）**：`app/system/include/function/common.func.php:51` 的 `daddslashes()` 对数组递归，对字符串执行：
  ```php
  if(!defined('IN_ADMIN')){
      $string = trim(addslashes(sqlinsert($string)));
  }else{
      $string = trim(addslashes($string));
  }
  ```
  前台请求未定义 `IN_ADMIN` 时先过 `sqlinsert()`——它过滤大量 SQL 关键字，且一旦命中就把参数直接返回空，`sleep`、`select`、`union` 等都用不了；而 `IN_ADMIN` 只在 `admin/index.php` 中 `define('IN_ADMIN', true)`，从后台入口进入时分支走到 `else`，只剩 `addslashes`。
- **addslashes 挡不住未加引号的数值上下文**：`addslashes` 只转义 `'`、`"`、`\`、NUL，不改变数字字面量后面的 `or sleep()`；因此只要拼接点没有给值加引号，注入仍然成立。
- **注入点 1（留言 message 模块）**：`app/system/message/web/message.class.php:37` 的 `add()`：
  ```php
  $met_fd_ok=DB::get_one("select * from {$_M[table][config]} where lang ='{$_M[form][lang]}' and  name= 'met_fd_ok' and columnid = {$_M[form][id]}");
  ```
  `columnid = {$_M[form][id]}` 无引号包裹。`id=10 or sleep(0.01)` 后 SQL 变成 `... columnid = 10 or sleep(0.01)`。
- **后台方法调度限制**：`admin/index.php` 把 `$_GET['m']/['n']/['c']/['a']` 分别写入 `M_MODULE/M_NAME/M_CLASS/M_ACTION` 后 `require_once '../app/system/entrance.php'`；直接 `a=add` 报 `add function no permission load!!!`（只允许调用 `do` 开头的方法）。同一类里正好有 `domessage()`：
  ```php
  public function domessage() {
      global $_M;
      if($_M['form']['action'] == 'add'){ $this->check_field(); $this->add($_M['form']); }
  }
  ```
  于是用 `a=domessage&action=add` 即可间接触发 `add($_M['form'])`；`$_M['form']` 就是经过 `daddslashes` 的 GET/POST 参数。
- **check_field 绕过**：`domessage()` 在 `add()` 前调用 `check_field()`，表单校验必须满足；抓一次正常留言请求，把 `para137`/`para186`/`para138`/`para139`/`para140` 等字段照抄进 payload 即可通过。
- **验证码时序（留言）**：留言 `add()` 先执行上面那条 `DB::get_one(... columnid = ...)`，之后才检查 `met_fd_ok` 配置与 `check_pin($_M['form']['code'])`（`met_memberlogin_code` 开启时）——注入在验证码校验之前就已执行，所以无需真实验证码也能触发注入。
- **注入点 2（反馈 feedback 模块）**：`app/system/feedback/web/feedback.class.php:39` 的 `add()` 开头 `columnid='{$_M[form][id]}'` 有引号，但后面
  ```php
  $met_fd_type=DB::get_one("select * from {$_M[table][config]} where lang ='{$_M[form][lang]}' and  name= 'met_fd_type' and columnid = {$_M[form][id]}");
  ```
  的 `columnid = {$_M[form][id]}` 同样无引号。该模块的 `check_pin` 验证码校验在 `add()` 流程前部（在 `$met_fd_type` 查询之前），且还有 `checkword()/checktime()`、120 秒请求间隔限制——实际利用需要每次带有效验证码（作者测试时把验证码校验注释掉）；且需要 `lang=cn`、`id=44`。
- **时间盲注耗时与行数**：`sleep()` 在 SQL 中按满足条件的行逐行执行，`0.01` 秒的实测响应约 8.7 秒（留言）/27.7 秒（反馈），`sleep` 时长要按目标表数据量调小，否则一次请求就会超时。

## 触发条件

- 目标为使用 `$_M['form']` 伪全局变量 + `daddslashes()` 的 PHP CMS；全局过滤存在 `IN_ADMIN` 分支（后台入口定义常量后跳过 `sqlinsert` 关键字黑名单）。
- 后台 `admin/index.php` 的路由可达（`m/n/c/a` 与 `M_*` 常量）；存在 `do` 前缀包装方法把 `action=add` 分派到 `add()`。
- 目标模块的 SQL 拼接点对 `id` 未加引号（`columnid = {$_M[form][id]}`），且 `addslashes` 之后的数值上下文仍可注入。
- 留言：`check_field()` 所需字段可从正常表单获得；验证码校验在查询之后。
- 反馈：知道 `lang`/`id` 取值（如 `lang=cn`、`id=44`），能通过验证码（或如测试般在本地关闭验证码）并接受 120 秒间隔。

## 利用步骤

1. 审计全局过滤：定位 `daddslashes()` 与 `IN_ADMIN` 定义（`admin/index.php`），确认从后台入口进入会跳过 `sqlinsert()` 关键字过滤。
2. 寻找未加引号的拼接点：目标模块 `add()` 的 `columnid = {$_M[form][id]}`；确认只有 `do*` 前缀方法可从后台路由调用，找同类的 `domessage()`/`dofeedback()` 包装方法。
3. 先抓一轮正常留言/反馈提交，记录 `check_field()` 需要的字段（`para137=admin`、`para186=a@a.com`、`para138=15555555555`、`para139=admin`、`para140=admin` 等）。
4. 留言注入：向 `admin/index.php` 发 `m=web&n=message&c=message&a=domessage&action=add` + 正常 `para*` 字段 + `id=10 or sleep(0.01)`；观察响应延迟（约 8.7s）确认时间盲注。也可把 SQL 用 `die()` 方式打印出来确认拼接（测试环境）。
5. 反馈注入：`m=web&n=feedback&c=feedback&a=dofeedback&action=add&lang=cn&id=44 or sleep(0.01)`；该路径需真实验证码且每次间隔约 120 秒，测试时可本地注释验证码；观察延迟（约 27.7s）。
6. 真实利用改用布尔盲注或更短延时/条件睡眠（如按字符逐位 `sleep(0.01)` 乘行数），或找原作者提供的布尔盲注 payload 参考；把 `id` 值换成 `or <布尔条件>` 观察页面差异。
7. 修复验证：把 `id` 用单引号包裹或强转整数（`intval`）后，上述 payload 不再生效。

## PoC

```http
GET /admin/index.php?m=web&n=message&c=message&a=domessage&action=add&para137=admin&para186=a@a.com&para138=15555555555&para139=admin&para140=admin&id=10%20or%20sleep(0.01) HTTP/1.1
Host: target
```

实际拼出的 SQL（截图回显）：

```sql
select * from met_config where lang ='' and name = 'met_fd_ok' and columnid = 10 or sleep(0.01)
```

```http
GET /admin/index.php?m=web&n=feedback&c=feedback&a=dofeedback&action=add&lang=cn&id=44%20or%20sleep(0.01) HTTP/1.1
Host: target
```

（反馈路径验证码在 SQL 之前 + 120 秒请求限制；测试时需真实验证码或在本地把验证码校验注释掉。）

## 变体与关联

- **布尔盲注替代**：把 `sleep(...)` 换成条件表达式（`or <条件>`），按页面差异判定真假；文章提到原作者提供了布尔盲注方式。
- **绕过 `sqlinsert` 的其他路线**：若不能走后台入口（`IN_ADMIN` 未定义），只能靠编码/空白/大小写/注释规避 `sqlinsert` 关键字黑名单；同 CMS 系存在“Base64 解码发生在过滤之后”的绕过（[[web-generic-sqli-metinfo-search-para-base64-blind]]）。
- **同根因（addslashes + 未加引号数值参数）**：[[web-generic-sqli-kkcms-numeric-cid-id-del-injection]]、[[web-generic-sqli-bluecms-adjs-ad-id-union-injection]]、[[web-generic-sqli-seacms-v99-admin-unquoted-concat-leftselect-eid]]。
- **路由/调用链障碍**：只允许 `do` 前缀方法（直接调 `add` 报 `no permission load`）→ 找 `do*` 包装方法 + `action` 参数分派；`check_field` 用正常提交字段绕过；验证码校验顺序（查询前/后）决定利用成本。
- **边界**：`IN_ADMIN` 不可达；`sqlinsert` 在后台分支也执行；`id` 被引号包裹或 `intval`；验证码在查询前且不能过；120 秒限制无法接受时，反馈点不可用。

## 检测与防御

- **修复**：`id` 一律使用参数化查询或 `intval()` 强转；SQL 中数值参数不要拼接。`daddslashes` 不应因 `IN_ADMIN` 分支降低过滤强度（后台输入同样不可信）。
- **审计**：全局搜索 `columnid = {`、`{$_M[form]` 等未加引号拼接；检查所有 `do*` 方法是否把用户可控的 `action` 分派到内部方法；检查验证码/权限校验是否位于危险查询之前。
- **加固**：验证码校验前移并绑定会话、限制请求频率；统一错误提示；对 `admin/index.php` 的 `m/n/c/a` 路由做白名单。
- **检测**：请求参数出现 `sleep(`、`or `、`and `、`benchmark`、`extractvalue` 等；同一接口反复慢响应；`$_M` 路由参数指向不存在/敏感模块类；WAF 监控 `m=web&n=message&c=message&a=domessage` 类组合。
