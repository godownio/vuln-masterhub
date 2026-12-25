---
id: web-generic-xss-phpcms963-change-credit-to-messagequeue-stored
title: PHPCMS 9.6.3 会员积分兑换存储型 XSS：fromvalue=0.6 经 intval 变 0 绕过点数校验，to 参数 explode('_') 后随 sys_auth 加密发 phpsso changecredit 进 messagequeue，后台「通信信息」未过滤输出触发 onmousemove=alert(1)
type: scenario
domain: web
path: web/generic/xss
technique: phpcms963-change-credit-to-messagequeue-stored-xss
tags:
- phpcms
- stored-xss
- business-logic
- intval-bypass
- messagequeue
- admin-panel
- php
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
affected_versions: PHPCMS 9.6.3
verification:
  verified_by: verifier-V1487
  verified_at: '2026-12-21T19:46:39+08:00'
  notes: 已对照原文与截图01核对：change_credit() 的 fromvalue=intval($_POST["fromvalue"])、from 弱比较、to=explode("_", $_POST["to"])，ps_changecredit→_ps_send→_ps_post→auth_data/sys_auth 加密，phpsso 构造解密→changecredit→messagequeue::add 入库，后台通信信息未过滤输出触发 onmousemove=alert(1)，均与原文及截图（通信数据含 "totypeid":"","credit":0,"action":"change_credit"）一致；原文 PoC 行照录并说明 to 无下划线时载荷落 noticedata["toappid"]，与截图一致。修正：原理中含反引号的 from 值改用双反引号代码段以正确渲染。受影响版本按原文标题（PHPcms9.6.3存储型XSS，且称长期未修复）设为 PHPCMS 9.6.3。dedup 仅与同产品其它漏洞卡 related，非同链，保留。未独立复现
url: /docs/web/generic/xss/web-generic-xss-phpcms963-change-credit-to-messagequeue-stored/
draft: false
kb_aliases:
- PHPCMS 积分兑换 XSS
- phpcms change_credit 存储型 XSS
- phpsso changecredit messagequeue 注入
- to 参数 explode('_') XSS
- fromvalue=0.6 intval 绕过
- phpcms 9.6.3 后台通信信息 XSS
- 会员积分兑换 存储型XSS
---

## 一句话结论

PHPCMS 9.6.3 会员积分兑换（`/phpcms/modules/member/index.php` 的 `change_credit`）里，`intval($_POST['fromvalue'])` 让 `fromvalue=0.6` 变成 0 从而绕过「积分不足」校验（未充值 0 分也能提交）；请求参数 `to` 按 `_` 拆成 `toappid`/`to`（`totypeid`），随 `ps_changecredit` 经 `auth_data`/`sys_auth` 加密发给自己站点的 `phpsso changecredit` 方法，最终 `messagequeue::add('change_credit', ...)` 把含攻击者字符串的 `noticedata` 写入数据库；管理员在后台「phpsso 管理 → 通信信息」查看时该数据未经 HTML 过滤输出，存储型 XSS 触发（原文截图弹出 alert(1)）。

## 原理

- **入口与业务校验绕过**：`change_credit()` 先 `$fromvalue = intval($_POST['fromvalue'])`，再 `if($from == 1){ if($memberinfo['point'] < $fromvalue) showmessage(need_more_point) }`。未充值会员 `point=0`，但传 `fromvalue=0.6`（或 0.9）经 `intval` 得 0，`0 < 0` 为假，校验被绕过；`from` 只需等于 1（原文用 ``from=1id=1`setset'`` 这种以数字 1 开头的字符串，经 PHP 弱比较 `== 1` 仍成立）。
- **to 参数被拆分后进入消息队列**：`$toappid_to = explode('_', $_POST['to'])`，`$toappid = $toappid_to[0]`、`$to = $toappid_to[1]`（原文标注「这个是问题的参数」）。这两个值作为 uid/from/toappid/to/credit 中的字段传给 `ps_changecredit`。
- **内部 HTTP 自调用 + 对称加密**：`ps_changecredit` → `_ps_send('changecredit', ...)` → `_ps_post($this->ps_api_url."/index.php?m=phpsso&c=index&a=changecredit", ..., $this->auth_data($data))`；`auth_data` 把各字段拼成 `k=v&...`（对值做 `_ps_stripslashes`）后用 `sys_auth` 加密（加密与解密同一函数），POST 形如 `v=版本&appid=APPID&data=urlencode(sys_auth($s))`。
- **phpsso 侧解密并入库**：`phpsso` 构造函数从 `$_POST['appid']`/`$_POST['data']` 取值，用对应 `authkey` 做 `sys_auth($_POST['data'], 'DECODE', ...)` 后 `parse_str` 成 `$this->data`；`changecredit()` 取 `uid/toappid/from/to/credit`，`$this->to` 进入 `$noticedata['totypeid']`（`$this->toappid` 进 `noticedata['toappid']`），计算 `credit = floor(credit * torate / fromrate)` 后 `messagequeue::add('change_credit', $noticedata)` —— `array2string($noticedata)` 后 `$db->insert(...)` 入库。
- **为什么两次 GPC 之后仍能 XSS**：系统开启 GPC（magic_quotes_gpc 模拟，两次：初始化一次、phpsso 一次），但入库内容是经过 `array2string` 的字符串（原文称「进去的数据是经过两次 gpc 的」）；漏洞的本质是**输出端未做 HTML 转义**（原文「输出跟模板就不说了，反正没过滤直接出来」）——存储数据里的 `"` / `>` 等字符在后台「通信信息」页面按 HTML 渲染，用 `}" onmousemove=alert(1)>//` 这类载荷闭合 JSON/属性并注入事件属性，管理员鼠标移到该行即执行。
- **链条小结（原文）**：从积分兑换表单提交 → 数据整理成数组经 `sys_auth` 加密 → 服务器发包给自己 → phpsso 用 `sys_auth` 解密 → 调 `changecredit` → `insert` 入库 → 管理员在后台点开「通信信息」时触发 XSS。

## 触发条件

- 目标为 PHPCMS 9.6.3（原文版本），会员模块开启积分兑换且 phpsso 通信配置正常（能自调用 `phpsso` 接口）。
- 攻击者只需注册并登录一个普通会员帐号（无积分即可，靠 `fromvalue` 小数绕过）。
- `POST /index.php?m=member&c=index&a=change_credit`，带 `dosubmit=1`、`fromvalue=0.6`、`from=1`（或 `1...` 弱比较可过）与恶意 `to`。
- 管理员在后台打开「phpsso 管理 → 通信信息」并发生鼠标/操作交互（`onmousemove` 触发）。
- 原文称该问题「很久以前发过但一直没修复」，无 CVE 编号。

## 利用步骤

1. 注册并登录一个会员帐号。
2. 访问积分兑换接口页面：`http://<target>/index.php?m=member&c=index&a=change_credit`（提交表单）。
3. POST 提交：`dosubmit=1&fromvalue=0.6&from=1&to=<载荷>`（原文载荷见 PoC）；`fromvalue` 小数经 `intval` 变 0 绕过积分不足校验，`to` 中的内容随内部 `sys_auth` 调用进入 phpsso 的 `changecredit` 并写入 `messagequeue` 的 `noticedata`（`toappid`/`totypeid` 字段）。
4. 管理员在后台「phpsso 管理 → 通信信息」看到「积分兑换」操作记录，数据未转义直接输出，载荷中的事件属性被解析：鼠标移到该行触发 `alert(1)`（原文截图）。
5. 实战中把 `alert(1)` 换成窃取管理员会话 Cookie / 后台操作（如新增管理员、写模板）的脚本。

## PoC

原文 PoC（照录；原文该行 `to` 段未带 `_`，故 `explode('_')` 只取到 `$toappid`，载荷落到 `noticedata['toappid']`，`"totypeid":""`——与截图一致）：

```http
POST /index.php?m=member&c=index&a=change_credit HTTP/1.1
Host: localhost
Content-Type: application/x-www-form-urlencoded

dosubmit=1&fromvalue=0.6&from=1id=1`setset'&to=}" onmousemove=alert(1)>//
```

原文截图 01.png 结果：后台 `localhost/index.php?m=admin`（当前 phpsso 管理 → 通信信息）出现「积分兑换」记录，通信数据列可见形如 `…VV","totypeid":"","credit":0,"action":"change_credit"}` 后再接「查看」链接的 JSON 风格片段；页面弹出 `localhost 上的网页显示：1`（alert(1) 触发）。

## 变体与关联

- 同类：PHPCMS 会员/前台参数进入后台无转义输出的存储型 XSS 思路；同产品其它卡见 [[web-generic-auth-phpcms-admin-session-cookie-forge]]（后台 session cookie 伪造）、[[web-generic-sqli-phpcms962-member-auth-cookie-sqli]]、[[web-generic-sqli-phpcms960-down-ak-parse-str]]、[[web-generic-file-upload-phpcms9-member-register-editor-remote-copy-php]]、[[web-php-rce-phpcms-block-template-cache-write-include]]（PHPCMS 其他漏洞链）。
- 变体：`to=<appid>_<totypeid>` 同时给两段时，`totypeid` 也进 `noticedata`（同为未转义输出点）；`fromvalue` 用 0.9 等任意 (0,1) 小数同样 intval→0；`from` 用弱比较过的以 1 开头字符串；`sys_auth` 密钥来自 `applist[appid]['authkey']`，`appid` 可控。
- 边界：需会员注册开放且有积分兑换功能；管理员需查看「通信信息」并触发鼠标事件（onmousemove 需交互，可用 onfocus/onerror 等替代但受浏览器/位置限制）；两次 GPC 会转义单引号，载荷设计要避开被转义的引号（原文用 `"` 与 `}` 闭合属性）。

## 检测与防御

- 输出端：后台「通信信息」等展示 `messagequeue` 数据处按 HTML 实体转义（`htmlspecialchars`），不要直接把 `array2string` 结果拼进 HTML/属性。
- 输入端：`fromvalue` 用 `intval` 后同时校验 `> 0`；`to` 严格校验 `appid_totypeid` 白名单格式（`^\d+_\d+$`）；对 `from` 用严格比较 `===`。
- 日志：监控 `m=member&c=index&a=change_credit` 中 `fromvalue` 为小数字符串、`to` 含 `<`/`"`/事件属性attr 的请求；关注非整数 `from`。
- 升级 PHPCMS 到修复版本；给后台加额外输入输出过滤与 CSP。
