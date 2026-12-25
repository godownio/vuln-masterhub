---
id: web-generic-auth-captcha-unset-but-hash-token-nonreuse-weak-password-username-enum
title: 验证码未销毁但后置 `md5(值 + captcha) == token` 逐次变化使其不可复用；登录只校验密码字段+验证码、不校验用户名 → 固定弱口令（123456）反向遍历用户名枚举弱口令账户
type: scenario
domain: web
path: web/generic/auth
technique: captcha-unset-hash-nonreuse-reverse-weak-password-username-enum
tags:
- captcha
- auth-bypass
- logic-flaw
- weak-password
- username-enumeration
- bruteforce
- php
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1326
  verified_at: '2026-12-16T17:12:07+08:00'
  notes: 已对照原文与图11/12/13核对：Round5 仿写代码两分支 $_SESSION['captcha']=null 被注释、$key = md5($str + $_REQUEST['captcha']) 与 $token=$_POST['token'] 比较、未校验用户名、固定 123456 反向遍历用户名、Intruder 结果长度 1897/1895 与 427/430 及「该用户未启用」响应均与原文一致（confidence medium 因原文为仿写代码+截图）；无 CVE/版本（未 set affected_versions）；未执行 PoC。
url: /docs/web/generic/auth/web-generic-auth-captcha-unset-but-hash-token-nonreuse-weak-password-username-enum/
draft: false
kb_aliases:
- 验证码未销毁不可复用
- 反向遍历用户名弱口令
- 固定弱密码枚举用户名
- 登录不校验用户名
- md5 值 captcha token 校验
- 弱口令反向撞库
---

## 一句话结论

「验证码未销毁」不等于可复用：原文 Round 5 的代码在验证码比对之后又做了 `$key = md5($str + $_REQUEST['captcha']); $token = $_POST['token']; if ($key == $token) echo "Hi 登录成功";` 的二次校验，因为 `$str`/hash 每次都不一样，验证码实际无法复用也不可爆破；但该登录逻辑「仅仅校验了密码字段加验证码，用户名并未校验」，于是作者反过来固定弱口令（`123456`/`111111`/`123123` 等）遍历用户名，从响应差异（长度/状态/文案）筛出用弱口令的账户，实战中拿到几十个用户口令。

## 原理

- **验证码未销毁但被后置检查抵消**：原文仿写代码（来自某甲方系统）里验证码比对的两条分支都注释掉了 `$_SESSION['captcha']=null;`（未销毁），看起来可复用；但紧接着执行
  ```php
  $key = md5($str + $_REQUEST['captcha']);
  $token = $_POST['token'];
  if ($key == $token) { echo "Hi 登录成功"; }
  ```
  原文说明「后面进行了校验，每次 hash 都不一样，变相的导致了验证码不可复用、不可爆破」——`$str` 每次不同（PHP 里 `+` 是算术加），整体 hash 随之变化，使得单靠「复用验证码爆破密码」不成立。
- **真正的薄弱点：用户名未参与校验**：原文指出该登录逻辑「仅仅校验了密码字段加验证码，用户名并未校验」。凭据校验没有把 username 绑定进来/没有对用户名做校验，登录是否成功由「密码字段 + 验证码」的组合决定，用户名只是请求里的附带字段。
- **反向利用（固定弱密码、遍历用户名）**：既然校验只看密码不看用户名，攻击者可固定一个弱口令（`123456`、`111111`、`123123` 等），用 Burp Intruder 把用户名位换成候选用户名字典逐个提交；若某用户名对应的账户口令正是该弱口令就会得到不同的成功响应（原文截图：长度 1897/1895/… 与 427/430 等差异，另有 `{"status":0,"message":"该用户未启用，请检查重试","data":null}` 这类可区分文案），由此批量获得「口令为弱口令」的账户。原文称用 `123456` 遍历用户成功拿到几十个用户口令。
- **案例接口**：原文案例为 JSON 登录接口，请求体含 `username`、`password`、`checkCode` 等字段（截图：`{"username":"admin","password":"…","checkCode":"1215", …}`），响应 `{"status":0,"message":"密码错误，请检查重试","data":null}`。

## 触发条件

- 登录接口的凭据校验与用户名解耦（只校验密码字段+验证码，不校验用户名），或用户名不参与认证判断；
- 登录后置的 hash/token 校验让验证码不可复用（不能简单「一码多用」爆破密码）；
- 攻击者能自动提交大量「固定弱密码 + 候选用户名」请求（验证码可自动计算/绕过，或该校验不含需要人工识别的验证码）；
- 响应在「用户名正确且弱口令命中」与「未命中/未启用」之间有可区分差异（长度、状态、文案）。

## 利用步骤

1. 抓登录包，确认接口字段与校验字段（如 `username`、`password`、`checkCode`/`token`）和响应格式。
2. 判断验证码是否可复用：重放同一验证码/同一包观察是否仍通过；若每次 hash/token 不同（如原文 `md5($str + captcha) == token`），放弃「验证码复用 + 密码爆破」思路。
3. 改用反向思路：固定一个最常见弱口令（`123456` 等），用 Burp Intruder 把 `username` 位设为候选用户名字典批量提交（保持同一个 password）。
4. 结果页按响应长度/状态/文案差异（如 1897 vs 427/430、`该用户未启用` 等）筛出命中用户名，即口令为 `123456` 的账户。
5. 轮换其它弱口令（111111、123123 等）重复，合并命中结果并登录验证。

## PoC

```php
// 原文仿写代码（Round 5）
if (strtolower($_REQUEST['captcha']) == $_SESSION['captcha']) {
    echo '验证码正确';
    // $_SESSION['captcha'] = null;   // 未销毁
} else {
    echo '验证码错误';
    // $_SESSION['captcha'] = null;
}
$key = md5($str + $_REQUEST['captcha']);   // 每次都不一样 → 验证码不可复用
$token = $_POST['token'];
if ($key == $token) { echo "Hi 登录成功"; }
```

```text
# Burp Intruder：fixed password=123456，payload = 用户名字典
POST /api/user/login HTTP/1.1
Content-Type: application/json

{"username":"§admin§","password":"<123456的加密/编码值>","checkCode":"1215"}
# 结果按响应长度/文案差异筛出弱口令账户（原文：123456 遍历命中几十个用户）
```

## 变体与关联

- 变体：任何「固定弱密码 + 枚举用户名」的反向弱口令发现（登录校验不看用户名、或不存在用户名即可进入密码校验等逻辑）。
- 关联：[[web-generic-auth-captcha-ocr-username-enumeration-same-password]]（用户名=口令批量登录）、[[web-generic-auth-error-message-username-enumeration]]（错误文案枚举用户名）、[[web-generic-auth-captcha-parameter-controlled-universal-code]]。
- 边界：服务端把用户名与密码/令牌绑定校验且对失败返回统一提示时，此反向枚举无效；验证码强一致且不可自动计算时批量请求受阻；未命中弱口令的用户名无法从响应直接区分。

## 检测与防御

- 检测：登录响应对不同用户名存在长度/文案差异；同一密码值 + 大量不同用户名的高频登录尝试；`md5(值+captcha)==token` 这类未绑定用户名的自定义校验代码。
- 防御：用户名与密码必须一起参与认证校验；对不存在/未启用/密码错误的响应统一文案与结构，避免任何枚举 oracle；口令强度策略禁止弱口令；验证码一次性、服务端绑定会话；对登录失败做频率限制与账户锁定。
