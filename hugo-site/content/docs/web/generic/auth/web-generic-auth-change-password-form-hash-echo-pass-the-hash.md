---
id: web-generic-auth-change-password-form-hash-echo-pass-the-hash
title: 修改资料表单 oldpwd 字段回显当前密码哈希：view-source 即可拿到 hash，且后端直接比对 hash，拿到 hash 可直接重放改密
type: scenario
domain: web
path: web/generic/auth
technique: change-password-form-password-hash-echo-pass-the-hash
tags:
- web
- auth
- password-hash
- information-disclosure
- pass-the-hash
- seacms
- cms
cve: []
severity: medium
confidence: medium
status: verified
affected_versions: SeaCMS 7.2
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1371
  verified_at: '2026-12-18T17:40:30+08:00'
  notes: 已对照原文与全部 14 张图片核对：oldpwd value 回显截断 md5 哈希（substr(md5,5,20)）、chgpwdsubmit 直接比对哈希、general_log 仅按 id=2 更新、email 可改成他人邮箱但不能越权，均一致；affected_versions 保留。
url: /docs/web/generic/auth/web-generic-auth-change-password-form-hash-echo-pass-the-hash/
draft: false
kb_aliases:
- oldpwd value 回显密码哈希
- 表单预填密码哈希泄露
- view source 拿密码 hash
- 截断 md5 密码哈希泄露
- 改密表单 pass-the-hash
---

## 一句话结论

SeaCMS 7.2 会员中心「修改资料/修改密码」页面把当前用户的密码哈希直接写进 `<input type="password" name="oldpwd" value="ad283aa400af464c76d7">`（页面显示为圆点，但查看源代码/审查元素即可看到）；该哈希为 `substr(md5(明文),5,20)`（20 位十六进制，与数据库 `sea_member.password` 同值），可丢到 cmd5 等平台离线爆破弱口令；且 `member.php?action=chgpwdsubmit` 直接用提交的 oldpwd 与库中哈希比对（不要求明文），拿到哈希即可原样重放改密（改密成功后日志显示仅更新自己的 id）。

## 原理

- **密码哈希写入客户端 DOM**：修改资料表单的旧密码输入框 value 由服务端填成当前用户的 `password` 字段值（`<input class="form-control" type="password" name="oldpwd" value="ad283aa400af464c76d7" placeholder="输入旧密码">`）。`type=password` 只做视觉遮挡，源码/审查元素里就是 hash。
- **哈希算法削弱**：注册/改密时 `$pwd = substr(md5($m_pwd),5,20)` —— md5 后截取第 5 位起 20 个字符（80 bit），无盐；弱口令可经彩虹表/在线 cmd5 类平台反查（原文即此判断）。
- **改密接口以 hash 为凭据**：`member.php?action=chgpwdsubmit` 表单字段 `oldpwd/newpwd1/newpwd2/email`，后端把 oldpwd 与库中哈希比对后即 `update sea_member set password=..., email=... where id='<当前用户id>'`（general_log 显示只按 id='2' 更新）。直接提交从 HTML 拿到的 hash 原值即「资料修改成功」。
- **为什么成立**：把「密码等价物」输出给前端，又把它当作可直接提交的旧密码凭据（pass-the-hash）；hash 泄露渠道包括页面源码、审查元素、XSS、共用电脑、日志/备份等。
- **边界/非漏洞**：页面还允许把 email 改成别人正在用的邮箱（两个用户邮箱可相同），但更新只作用于当前会话对应的 id，作者测试后认为「不能越权修改，暂时无法利用」。

## 触发条件

- 目标为 SeaCMS 7.2 会员中心（或存在把密码哈希回填到表单 value 的同类实现）。
- 攻击者能查看页面源代码/审查元素/通过 XSS 等读到页面 DOM。
- 受害者密码较弱（可离线爆破）或后端改密接口接受哈希原值（本例是）。

## 利用步骤

1. 登录会员中心，打开 `member.php` 修改资料页。
2. 查看源代码/审查元素：`<input type="password" name="oldpwd" value="<20位hash>">`，该值与数据库 `sea_member.password` 相同。
3. 离线爆破：把 20 位 hex 哈希丢到 cmd5/hashcat 等平台比对弱口令（注意是 `substr(md5(pwd),5,20)` 的截断 md5，需按截断规则构造）。
4. 重放改密（pass-the-hash）：POST `member.php?action=chgpwdsubmit`，`oldpwd=<hash>&newpwd1=1223344&newpwd2=1223344&email=<自己的邮箱>` → 「资料修改成功」。
5. 用新密码登录。

## PoC

```html
<!-- 页面源码（type=password 只是视觉遮挡） -->
<input class="form-control" type="password" name="oldpwd" value="ad283aa400af464c76d7" placeholder="输入旧密码">
```

```http
POST /member.php?action=chgpwdsubmit HTTP/1.1
Content-Type: application/x-www-form-urlencoded

oldpwd=ad283aa400af464c76d7&newpwd1=1223344&newpwd2=1223344&email=User_A%40qq.com&...
```

```text
响应：系统提示 —— 资料修改成功
数据库：update sea_member set password = '702ad0f8326224b817c7', email = '...' where id = '2'
```

## 变体与关联

- 同族「密码哈希/口令等价物外泄」：Cookie/接口回显、日志泄露、接口过返回等；同路径下密码重置类卡见 [[web-generic-auth-seacms72-repswcode-default-y-password-reset]]。
- 变体：其它表单的 password 字段回显（如后台用户编辑页）；md5 截断/无盐等其他弱哈希存储。
- 边界：若哈希加盐+慢哈希（password_hash）则爆破困难；若服务端 oldpwd 要求明文（md5(明文)==hash）则提交 hash 原值不能直接改密，仍可离线爆破。

## 检测与防御

- 检测：安全性扫描检查 `input type="password"` 的 value 非空/等于库中哈希；源代码审查 `value="<?=$row['password']?>"` 类写法。
- 防御：表单不要回填密码哈希（只用 placeholder）；改密时要求重新输入旧密码并由服务端用 `password_hash/password_verify` 加盐慢哈希比对；不要把 password 字段输出到任何前端响应；Cookie/会话与改密操作加 CSRF 保护。
