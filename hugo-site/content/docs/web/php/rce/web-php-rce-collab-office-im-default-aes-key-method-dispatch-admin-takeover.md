---
id: web-php-rce-collab-office-im-default-aes-key-method-dispatch-admin-takeover
title: 某协同办公系统内置 IM 聊天模块默认 AES 密钥 + 未授权加密分发：可控 method 经 call_user_func_array 调用控制器继承链 public 方法，DAO query 写库添加管理员接管后台
type: scenario
domain: web
path: web/php/rce
technique: im-default-aes-key-unauth-method-dispatch-admin-takeover
tags:
- php
- oa
- im
- aes
- hardcoded-key
- default-key
- unauth
- call-user-func-array
- dynamic-dispatch
- method-invocation
- dao
- admin-add
- takeover
- rce
cve: []
affected_versions: 协同OA ≤4.6.1（含专业版，4.0 起内置该 IM 聊天模块）；内置 IM 聊天模块 ≤1.3
severity: critical
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1479
  verified_at: '2026-12-21T16:28:23+08:00'
  notes: 已对照原文及6张随图核对：parseRequest 解密取 userID/module/method/params、module 仅允许 chat、call_user_func_array(array($module,$methodName),$params) 动态分发、chat extends control extends baseControl、默认 AES 密钥为32个8、作者最终用 baseDAO query 写库添加管理员；原文明确给出受影响版本（协同OA<=4.6.1含专业版、4.0起内置IM模块、IM模块<=1.3），保留；原文未给 encrypt/decrypt 实现与最终 method/params，卡片已注明边界。
url: /docs/web/php/rce/web-php-rce-collab-office-im-default-aes-key-method-dispatch-admin-takeover/
draft: false
kb_aliases:
- OA 内置聊天模块 默认 AES 密钥
- 聊天接口 加密请求伪造
- 未授权 method 任意方法调用
- call_user_func_array 控制器继承链方法
- 默认密钥 写库 添加管理员 接管后台
- IM 接口 userID module method params
- 88888888888888888888888888888888 默认密钥
---

## 一句话结论

某协同办公系统（OA，含专业版）自 4.0 起内置的即时通讯（IM）聊天模块，其聊天入口把 AES 加密的 POST 原始体解密后只校验 `module == 'chat'`，默认/初始密钥硬编码为 32 个字符 `8`（`88888888888888888888888888888888`）；攻击者用默认密钥自行加密任意请求，令 `method` 指向控制器对象（chat 及其父类 control/baseControl）的任意 public 方法，再经 `call_user_func_array(array($module, $methodName), $params)` 动态调用。原文作者最终借 DAO 的 `query` 方法直接操纵数据库写入一个管理员账号，登录后台接管系统——整条链无需任何登录态。

## 原理

- **聊天协议与加密**：该 OA 的聊天模块对聊天信息做 AES 加密（原文）。聊天入口 PHP（OA Web 目录下的聊天入口）把工作交给 framework 层的聊天加载类，后者在 `parseRequest()` 中 `file_get_contents("php://input")` 读取原始 POST 体并 `$this->decrypt($input)` 解密，再从解密结果取 `userID`、`module`、`method`、`params` 四个字段。初始密钥是硬编码的 `88888888888888888888888888888888`（32 个 `8`），原文称绝大多数部署不会去改它——用这个公开默认密钥，任何客户端都能加密任意报文，等价于可伪造合法聊天请求。
- **唯一的访问控制是 module 限定**：`parseRequest()` 只判断 `if(!$module or !$method or $module != 'chat')`，不满足即返回 `kickoff` + `'Illegal Request.'`。此外 `login` 方法会 `unset($params[0])`（服务器名）；`params` 为数组且 `userID` 非空时把 `$userID` 追加为最后一个实参；**`method` 没有任何白名单或前缀限制**，`userID` 也完全由客户端在密文里自带（服务端不做会话/签名校验）。
- **动态分发即 sink**：框架随后 `new $className($moduleName, $methodName, $appName)` 实例化 chat 控制器（`class chat extends control`，位于 `app/sys/chat/control.php`），并以 `call_user_func_array(array($module, $methodName), $params)` 调用：`$module` 是 chat 控制器对象，`$methodName` 来自请求的 `method`，`$params` 来自请求的 `params`（非数组时还会先 `parse_str($params, $params)`）。
- **为什么能调到“任意”public 方法**：PHP 的 `call_user_func_array([$obj, $name], $args)` 可以调用对象所属类及其所有父类的 public 方法。chat 类继承 `control`（framework 层，含 `fetch` 等 public 方法）、`control` 又继承 `baseControl`，所以可调用面远超聊天业务方法，包含框架层继承下来的 public 方法。原文作者称在不断尝试后选定了 DAO 类（`baseDAO`）的 `query` 函数，执行 SQL 操纵数据库。
- **闭环到后台与命令执行**：用 `query` 向用户/管理员表插入一个管理员账号（原文：“添加一个管理员账号”），即可登录 OA 后台接管系统；后台「本地安装」确认弹窗会回显 Web 绝对路径、「备份」页回显数据库口令、「计划任务」功能可直接执行系统命令（原文以 `dir > <Web根>/a.php` 演示），整链因此可延伸到远程命令执行。
- **边界**：原文没有给出 `encrypt/decrypt` 的实现细节，也没有给出最终 `method` 名、`params` 结构以及从 chat 对象调用到 `baseDAO::query` 的具体调用路径（只给出“可调用父类方法 → 选 baseDAO::query → 写库加管理员”的结论）；因此卡内不臆造可直接复用的完整 payload，置信度标 medium。

## 触发条件

- 目标为受影响版本的协同办公系统：协同OA ≤4.6.1（含专业版），自 4.0 起内置该 IM 聊天模块；该 IM 聊天模块 ≤1.3（原文明确给出）；
- OA 自带的聊天入口 PHP 可未授权访问（HTTP POST 原始体）；
- 部署未修改聊天模块默认 AES 密钥（默认 32 个 `8`）；
- chat 控制器对象上存在可被利用的 public 方法（含继承自 control/baseControl 的框架方法，或可经由继承链调用到 DAO 的 `query` 写库）——原文作者用 DAO query 写库添加管理员。

## 利用步骤

1. 找到 OA 自带 IM 聊天模块的入口 PHP（原文位于 OA Web 目录 `www/` 下，模块加载类在 `framework/` 下），确认它对 POST 原始体做 AES 解密。
2. 用默认密钥 `88888888888888888888888888888888` 构造明文结构 `{userID, module:"chat", method, params}` 并 AES 加密，作为 HTTP POST 原始 body 发送（不携带登录态）。
3. 试探：非法报文会返回同样被加密的 `module=chat` / `method=kickoff` / `Illegal Request.`；`module` 必须为 `chat`、`method` 非空；`params` 为数组时 `userID` 会被追加到参数末尾。
4. 选 `method`：先调用 chat 自身或父类（如 control 的 `fetch` 等）public 方法验证“方法名可控”；原文作者继续在继承链/已加载类中尝试，最终选定 DAO 的 `query` 方法。
5. 写库：以 `params` 传入 SQL，用 `query` 向用户/管理员表插入一个管理员账号（原文：“添加一个管理员账号”）。
6. 用新管理员账号登录 OA 后台接管系统；后台可查看 Web 绝对路径与数据库口令，并用「计划任务」功能执行系统命令（详见同批后台功能卡）。

## PoC

原文未给出可复用的完整加密请求体（未贴 `decrypt/encrypt` 实现与最终 `method`/`params`）。原文给出的关键代码要点（据截图复述）：

```php
// framework 层聊天加载类 parseRequest() 要点
$input = file_get_contents("php://input");
$input = $this->decrypt($input);
$userID = !empty($input->userID) ? $input->userID : '';
$module = !empty($input->module) ? $input->module : '';
$method = !empty($input->method) ? $input->method : '';
$params = !empty($input->params) ? $input->params : array();

if (!$module or !$method or $module != 'chat') {
    // 返回加密后的 module=chat / method=kickoff / data='Illegal Request.'
    die($this->encrypt($data));
}
if ($module == 'chat' && $method == 'login' && is_array($params)) {
    /* params[0] is the server name. */
    unset($params[0]);
}
if ($userID && is_array($params)) {
    $params[] = $userID;
}

$this->setModuleName($module);
$this->setMethodName($method);
$this->setParams($params);
$this->setControlFile();
```

```php
// 分发要点
if (!is_array($params)) parse_str($params, $params);
$module = new $className($moduleName, $methodName, $appName);
ob_start();
call_user_func_array(array($module, $methodName), $params);
$output = ob_get_contents();
ob_end_clean();
```

请求结构示意（字段名来自原文，密钥为默认值；`method` 与 `params` 需按目标版本自行探测，原文未给出最终值）：

```
POST <OA>/www/<IM聊天入口>.php HTTP/1.1
Content-Type: application/octet-stream

AES_encrypt( {"userID":"<任意>","module":"chat","method":"<public方法名>","params":["<参数>"]} , key="88888888888888888888888888888888")
```

## 变体与关联

- 明文变体：库内 `web-php-rce-ajax-class-function-args-dynamic-dispatch-any-function`（用户可控 `__class`/`__function` 直达任意全局函数）是明文调度端点的同类“动态分发”sink；本卡是“加密协议 + module 固定、method 不受限”的对象方法调用变体。
- 同产品后台功能：拿到管理员后，后台「本地安装」确认弹窗回显 Web 绝对路径、「备份」页回显数据库口令、「计划任务」功能直接执行系统命令（同批另卡）。
- 默认密钥类通用问题：产品内置组件（IM、API、加密封包等）硬编码默认 AES 密钥且安装时未强制轮换，默认值在源码/文档中可查，攻击者可直接加密伪造请求；同类案例可见库内 `web-java-component-rebuild-unauth-file-read-install-config-aes-default-key`。
- 修复方向：安装时生成并存储随机密钥；聊天请求强制会话鉴权与签名（不能只信密文里的 userID）；对 `method` 做严格的业务白名单（禁止调用父类/框架方法）；升级到修复版本。

## 检测与防御

- 检测：聊天入口出现未登录来源的 POST 原始体（非官方客户端流量）；解密后 `module=chat` 但 `method` 非正常聊天业务方法（如框架方法、DAO 方法名）；日志中 `kickoff/Illegal Request` 异常高频出现（说明在枚举 method）；用户表新增管理员记录。
- 防御：修改默认 AES 密钥为随机高强度密钥；入口要求有效会话/签名；`call_user_func_array` 的 `$methodName` 只允许白名单内的业务方法，禁止继承链 public 方法暴露给外部调用；对 `params` 做类型和内容校验；升级修复版本。
