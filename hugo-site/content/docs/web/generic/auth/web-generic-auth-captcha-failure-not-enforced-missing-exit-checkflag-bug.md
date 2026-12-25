---
id: web-generic-auth-captcha-failure-not-enforced-missing-exit-checkflag-bug
title: 验证码校验失败仅提示不阻断（缺 exit/return、else 分支把 checkFlag 设成 true）：后续用户名/密码比对照常执行，填任意非空验证码即可绕过
type: scenario
domain: web
path: web/generic/auth
technique: captcha-check-failure-no-exit-login-continues
tags:
- captcha
- auth-bypass
- logic-flaw
- php
- java
- struts
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1326
  verified_at: '2026-12-16T17:12:05+08:00'
  notes: 已对照原文与全部18张图核对：img09 PHP Round4 验证码 if/else 仅 echo 未 exit 即继续 $pass=="CoolCat"; img10 Java/Struts else 分支 checkFlag=true（应为 false）后仍进入 checkAdmin 校验；img02 流程图、img04 Round1 复用、img05/06 Round2 字符集可控、img07/08 Round3 Cookie 明文、img11 Round5、img12/13 JSON 登录与 Intruder、img14/15 尺寸可控、img16/17 简单验证码 OCR 均与卡片一致；无 CVE/版本（未 set affected_versions）；未执行 PoC。
url: /docs/web/generic/auth/web-generic-auth-captcha-failure-not-enforced-missing-exit-checkflag-bug/
draft: false
kb_aliases:
- 验证码失败未阻断
- 验证码校验不生效
- 验证码错误继续登录
- 验证码只提示不拦截
- checkFlag 验证码
---

## 一句话结论

登录代码在验证码比对失败的分支只输出「验证码错误」/设置错误提示，却没有 `exit`/`return` 终止，或者把状态标记写反（验证码不匹配的 `else` 分支也 `checkFlag = true`），导致验证码校验只是「提醒」——程序继续执行后面的用户名/密码比对与登录逻辑；攻击者随便填一个非空（甚至错误）验证码即可照常做账号密码尝试，验证码形同虚设。

## 原理

- **PHP 演示（原文 img09）**：验证码比较的 if/else 两个分支只 `echo '验证码正确'` / `echo '验证码错误'`，之后**没有任何 exit 或 return**，代码继续执行：
  ```php
  if (strtolower($_REQUEST['captcha']) == $_SESSION['captcha']) {
      echo '验证码正确'; $_SESSION['captcha'] = null;
  } else {
      echo '验证码错误'; $_SESSION['captcha'] = null;
  }
  $pass = $_POST['pass'];
  if ($pass == "CoolCat") { echo "Hi 登录成功"; }
  exit();
  ```
  无论验证码对错都会走到 `$pass` 比较，验证码只是页面上的提示文字。
- **Java/Struts 案例（原文 img10，摘自某系统后台登录代码）**：
  ```java
  if (yzm != null && !yzm.equals("")) {
      String yzmReal = (String) session.getAttribute("code");
      if (yzmReal != null && yzm.equals(yzmReal)) {
          checkFlag = true;
          session.setAttribute("code", null);
      } else {
          checkFlag = true;                       // 应为 false：写错了
          session.setAttribute("code", null);
          request.setAttribute("yzmErr", "验证码不正确");
          ActionForward af = mapping.findForward("adminLogin");
          // af.setRedirect(true);
          return af;
      }
  } else {
      checkFlag = false;
      request.setAttribute("yzmErr", "验证码不能为空");
      ...
  }
  if (checkFlag) {
      // 这里才做 checkAdmin(userName, save_adminPassword) 的用户名/密码校验
  }
  ```
  验证码不匹配分支里 `checkFlag` 被赋成 `true`（本应 `false`），错误提示只是给用户看的——原文结论：「验证码只要不为空就可以继续对比密码，提示不影响」。
- **为什么成立**：验证码是防爆破的前置门禁，只有校验失败时**立即终止**请求（`exit`/`return`/`die`/抛异常/置失败标志并使后续分支不成立）才有效；只打印提示或状态标记写错，控制流仍进入凭据比对，验证码就不产生安全边界。
- **危害**：验证码形同虚设 → 登录接口可被 Burp Intruder/脚本无限尝试账号密码（口令爆破、撞库），且失败提示（验证码错误）可能误导管理员以为防护生效。

## 触发条件

- 登录/注册/找回口令等流程中验证码失败分支未终止（缺 `exit`/`return`）或返回提示后代码继续执行；
- 或状态标志（如 `checkFlag`/`isValid`）在失败分支被错误置真、未复位，导致后续凭据校验仍执行；
- 验证码字段只要非空即进入该分支（空值另有一些实现会跳过）。

## 利用步骤

1. 抓一个正常登录包（含 captcha 字段），故意填入错误验证码提交。
2. 观察响应：如果仍是「密码错误 / 用户名或密码不正确」之类进入凭据校验的反馈（而不是仅「验证码错误」且流程停止），说明验证码失败未阻断。
3. 用任意非空验证码（或保持不变的错误验证码）配合 Burp Intruder 对账号密码字典爆破/撞库。
4. 若提示文案只显示验证码错误但响应长度/状态仍反映凭据比对，按响应差异（长度、状态码、文案）判定爆破结果。

## PoC

```php
// 原文演示：验证码失败后无 exit，继续执行密码比较
if (strtolower($_REQUEST['captcha']) == $_SESSION['captcha']) {
    echo '验证码正确';
} else {
    echo '验证码错误';
}
$pass = $_POST['pass'];
if ($pass == "CoolCat") { echo "Hi 登录成功"; }
```

```text
# 测试步骤
POST /login.php  captcha=随便填错&pass=xxxx  →  仍返回密码校验结果（「验证码错误」后继续提示「密码错误/登录失败」）
```

## 变体与关联

- 变体：校验失败分支只 `request.setAttribute("err", "验证码不正确")` 后 fall through；或 `checkFlag` 等变量初值 true、只在校验通过时不变；或 `return` 返回的是错误信息对象而框架仍继续执行。
- 关联：[[web-generic-auth-captcha-client-side-only-validation-bruteforce]]（验证码仅前端校验）、[[web-generic-auth-captcha-parameter-controlled-universal-code]]（验证码其它绕过面）、[[web-generic-auth-captcha-cookie-missing-skip]]（缺失 Cookie 时跳过校验）。
- 边界：校验失败立即 `exit`/`die`/`return` 或抛异常、且后续凭据校验严格依赖验证通过标志时，本缺陷不成立。

## 检测与防御

- 检测：代码审计中看验证码校验失败分支是否终止流程；动态测试用错误验证码观察是否进入凭据校验（响应差异）；grep `验证码不正确` 后的控制流。
- 防御：任何验证码校验失败立即终止请求（`exit`/`return`/抛异常）；用统一「认证前置检查」函数，未通过直接返回；失败状态标志默认 false 且失败分支不得置 true；给关键登录流程加单元测试覆盖验证码失败路径；登录失败提示不要在验证码分支内继续执行。
