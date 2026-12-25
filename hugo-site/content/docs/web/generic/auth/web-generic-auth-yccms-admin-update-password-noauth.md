---
id: web-generic-auth-yccms-admin-update-password-noauth
title: YCCMS 3.4 AdminAction.update 无权限校验：未登录 POST username/password/notpassword 直接改写 admin(id=1) 口令并登录
type: scenario
domain: web
path: web/generic/auth
technique: yccms-admin-update-unauth-password-reset
tags:
- php
- yccms
- cms
- auth-bypass
- password-reset
- unauth
- idor
cve: []
severity: high
confidence: high
affected_versions: YCCMS v3.4
status: verified
created: '2021-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V894
  verified_at: '2026-11-17T07:16:39+08:00'
  notes: 已对照原文与截图核对：img22 AdminAction::update 仅校验 username/password/notpassword 非空与两次一致，无 $_SESSION['admin'] 判定；img23 AdminModel::editAdmin 执行 UPDATE my_admin SET username='...',password='...' WHERE id=1 LIMIT 1；img24 修改密码页面；img25 Burp 抓取 POST /yccms/admin/?a=admin&m=update body username/password/notpassword/send；img26 未登录会话重放仍返回『密码修改成功』；img27-29 新口令登录成功。卡内请求方法/路径/字段与截图一致。affected_versions 按原文 v3.4 源码包设置。判重：与 unauth-update-password-by-id 等其他系统改密卡产品/端点不同，dedup related/new，dup-scan 无本卡 pair。未复现。
url: /docs/web/generic/auth/web-generic-auth-yccms-admin-update-password-noauth/
draft: false
kb_aliases:
- YCCMS 任意密码修改
- AdminAction update 未授权
- editAdmin 无鉴权
- 未登录改管理员密码
- YCCMS 越权改密
---

## 一句话结论

YCCMS 3.4 的修改密码接口 `AdminAction::update()` 只校验用户名/新密码/确认密码非空且两次一致，完全没有检查 `$_SESSION['admin']` 等登录状态；未登录攻击者直接 POST `a=admin&m=update&username=admin&password=<新密码>&notpassword=<新密码>` 即可把 `id=1` 的管理员口令改成自己设定的值，随后用新口令登录后台。

## 原理

- **控制器无鉴权**：`controller/AdminAction.class.php` 的 `update()` 在 `isset($_POST['send'])` 后只做：
  - `validate::isNullString($_POST['username'])`、`password`、`notpassword` 非空校验；
  - `checkStrEquals($_POST['password'], $_POST['notpassword'])` 两次一致校验；
  - 然后 `$this->model->username = $_POST['username']; $this->model->password = sha1($_POST['password']); $this->_edit = $this->model->editAdmin();`
  没有 `isset($_SESSION['admin'])` 判定，也没有旧密码校验。
- **模型直接更新 id=1**：`model/AdminModel.class.php` 的 `editAdmin()` 执行 `UPDATE my_admin SET username='$this->username', password='$this->password' WHERE id=1 LIMIT 1`，即无条件改写管理员（id=1）的用户名与密码哈希。
- **为什么能未登录触发**：入口 `/?a=admin&m=update` 由前台路由直接分发到 AdminAction，方法本身不做会话检查；原文退出 admin 登录后（使用未登录会话）发送请求，响应仍返回"密码修改成功"。
- **危害**：管理员账号被直接接管，可登录后台部署/上传 Webshell，等同整站失陷；且攻击者还可把 username 改为自己的值（update 会同时更新用户名）。
- **与"越权"区别**：这不是水平越权，而是"认证缺失 + 固定 id=1 目标"，任何匿名访问者都能改管理员口令。

## 触发条件

- 目标为 YCCMS v3.4（原文标注）。
- 修改密码接口 `/?a=admin&m=update` 可从攻击者网络访问，未做 CSRF/登录校验。
- 知道管理员用户名（默认 `admin`；update 会把 username 覆盖为提交值，所以实际只需知道 id=1 存在）。
- 站点没有额外的 WAF/网关拦截该路径。

## 利用步骤

1. 先正常登录后台，打开「修改密码」页面，Burp 抓取提交请求，记录参数结构（`username`、`password`、`notpassword`、`send`）。
2. 退出登录（或使用全新未登录会话），用 Burp Repeater 重放请求。
3. 修改 `password` 与 `notpassword` 为新口令，例如 `123456`，`username` 保持 `admin`，发送。
4. 响应返回"密码修改成功"即证明漏洞存在。
5. 用 `admin / 123456` 登录后台，验证登录成功。
6. 登录后按后台功能继续利用（文件管理/模板编辑/上传等）。

## PoC

```http
POST /yccms/admin/?a=admin&m=update HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<未登录会话>

username=admin&password=123456&notpassword=123456&send=%E4%BF%AE%E6%94%B9%E5%AF%86%E7%A0%81
```

原文实测：退出 admin 登录后发送该请求，响应"密码修改成功："，随后用新口令登录成功。

## 变体与关联

- 同类"修改密码/资料接口无登录校验"的 CMS 很多，审计时重点看 update/save 方法是否读 `$_SESSION` 或用 `onlyLogin` 修饰器。
- 若接口有登录校验但无旧密码校验，仍可做 CSRF 改密或登录后的越权改他人密码。
- 关联：库内 CSRF 改密、未授权重置管理员口令类卡。

## 检测与防御

- 检测：未登录会话对 `a=admin&m=update` 的 POST；同一 IP 先改密后立即登录；管理员用户名/密码哈希被更新但无对应后台操作日志。
- 防御：修改密码必须校验登录态（`$_SESSION['admin']`）与旧密码，绑定 CSRF Token；模型层使用参数化更新并限定当前用户 id 而非固定 `id=1`；记录并告警敏感账户变更；对匿名访问后台路由做统一拦截。
