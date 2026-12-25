---
id: web-generic-auth-frontend-js-key-param-userinfo-unauth
title: 前端跳转登录页不等于鉴权：保留 index.html 读 index.js，UserEdit 路由 key 参数未授权遍历用户资料并枚举后台账号
type: scenario
domain: web
path: web/generic/auth
technique: frontend-client-redirect-js-route-key-param-unauth-userinfo
tags:
- web
- auth
- idor
- frontend
- javascript
- route-leak
- username-enumeration
- password-reuse
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V975
  verified_at: '2026-11-20T21:10:54+08:00'
  notes: 已对照原文及13张图核对：图03 登录成功 JS parent.location.href='index.html'、图06 引用 Content/js/index.js、图07 modalOpen 中 UserEdit.html?my=1&key=/UserImg.html?key=/UserEditPwd.html?old=1&key= 三个路由、图08 key=1 显示 admin/管理员/手机号、图09 key=4 显示 adminjava/管理员2、图10 Intruder 命中 admin2:123、图11 第二系统 .aspx 文件列表、图12 头像 base64 上传、图13 冰蝎连 83 端口 aspx，均与卡一致；无验证码为原文明确，失败锁定为推断点；未实机复现
url: /docs/web/generic/auth/web-generic-auth-frontend-js-key-param-userinfo-unauth/
draft: false
kb_aliases:
- index.html 一闪而过
- 前端路由跳转绕过
- key 参数越权
- UserEdit.html?key=
- JS 泄露后台路由
- 未授权读取用户资料
- 多端口后台口令复用
---

## 一句话结论

后台 SPA 只用前端 JS 在页面加载后跳转到登录页时，未登录用户仍能拿到 `index.html` 与它引用的 `index.js`；JS 里写死的 `UserEdit.html?my=1&key=<用户ID>`、`UserImg.html?key=` 等编辑页路由由服务端直接返回且不做鉴权，改 `key` 即可遍历任意用户的用户名、真实姓名、部门与手机号等资料，顺带得到一批后台账号，再用无验证码登录口做弱口令爆破、并复用口令进入同主机的其它系统，最终在上传功能宽松的系统上 Getshell。

## 原理

- **前端跳转不是访问控制**：登录成功后 JS 执行 `parent.location.href='index.html'`，未登录访问 `index.html` 时同一段 JS 又把它弹回登录页。页面确实“闪一下”，但 HTML 和 JS 已经完整下发到浏览器；用 Burp 拦截响应、禁用 JavaScript 或直接请求静态资源，就能读到后台页面结构与全部前端代码。
- **index.js 泄露路由与参数语义**：后台的 `modalOpen` 调用把编辑页地址写成常量，例如个人信息修改 `Modules/Sys/UserEdit.html?my=1&key=<vm.user.UserId>`、头像修改 `UserImg.html?key=`、密码修改 `UserEditPwd.html?old=1&key=`。这些 URL 既是页面路由，也暴露了参数名 `key` 与它的含义（用户主键）。
- **服务端对页面与 key 不做鉴权**：直接 GET `UserEdit.html?key=1` 会返回 admin 的完整资料（用户名、真实姓名、部门、手机号、邮箱），`key=4` 返回另一账号；`key` 是自增用户 ID，遍历即可批量读取用户资料。服务端既没有校验登录态，也没有校验 `key` 是否等于当前会话用户。
- **用户名枚举与弱口令**：这些编辑页直接显示用户名，遍历 key 就得到后台账号清单；登录口没有验证码与失败锁定，用 Burp Intruder 对账号清单跑弱口令即可命中（案例中 `admin2:123`）。
- **口令复用放大战果**：同一 IP 的多个端口运行不同的后台系统，登录界面相似且共用同一套账号口令；在一个系统拿到的 `admin2:123` 可直接登录另一个端口的管理系统，后者上传功能允许直接传 `.aspx` 文件，上传冰蝎马后 Getshell。
- **为什么成立**：系统的权限模型依赖前端菜单/路由跳转做“隐藏”，服务端页面与接口按客户端传入的 `key` 取数；只要请求能到达，就返回数据。

## 触发条件

- 目标为前后端分离/SPA 后台，登录校验或路由守卫仅在浏览器端执行（JS 跳转、前端路由 hook）。
- 前端 JS 中存在编辑/详情页路由，参数为用户 ID 等可直接遍历的主键（key、id、uid）。
- 服务端页面/接口未校验登录态与对象归属，或只校验“已登录”不校验“是否本人”。
- 登录口无验证码/失败锁定，或同主机多系统存在默认口令/口令复用。
- 测试须在授权范围内；批量遍历用户资料时控制频率并避免落盘敏感数据。

## 利用步骤

1. 访问后台入口，观察登录后的跳转目标（如 `index.html`）；直接访问该页面，注意是否“闪一下”后跳回登录页。
2. 用 Burp 拦截该请求并保持页面响应（或浏览器禁用 JS / 直接请求静态资源），查看 `index.html` 源码，收集 `Content/js/*.js` 等脚本引用。
3. 逐个打开业务 JS，搜索 `modalOpen`、`url:`、`.html?`、`key=`、`id=`、`UserId` 等关键字，整理页面路由与参数。
4. 对形如 `UserEdit.html?key=1` 的路由逐个替换 `key`（1、2、3…），观察是否直接返回用户资料；记录用户名用于账号枚举。
5. 把收集到的用户名导入 Burp Intruder，对无验证码登录口做低速弱口令尝试；根据响应长度/跳转判断成功。
6. 用命中的口令尝试登录同主机的其它端口/子系统的后台（同厂商/同数据库常见口令复用）。
7. 在进入的系统里寻找上传点；若允许脚本后缀直传，上传 WebShell 并验证连通，完成取证后清理。

## PoC

```text
# 1) 读取后台页面与前端 JS（未登录）
GET /index.html HTTP/1.1
Host: target:86
GET /Content/js/index.js HTTP/1.1
Host: target:86

# 2) index.js 中泄露的编辑页路由（key 即用户 ID）
GET /Modules/Sys/UserEdit.html?my=1&key=1 HTTP/1.1
Host: target:86
GET /Modules/Sys/UserEdit.html?my=1&key=4 HTTP/1.1
Host: target:86

# 3) 用泄露的用户名做弱口令登录（Burp Intruder 示意）
POST /Login/CheckLogin HTTP/1.1
Host: target:86
Content-Type: application/x-www-form-urlencoded

username=admin2&password=123
```

## 变体与关联

- **同主键的写接口**：编辑页能读，同路由的保存接口往往也能按 `key` 写，测试时同步检查 update/delete；前端路由泄露 + 对象级授权缺失的通用链见 [[web-generic-auth-js-route-leak-idor-update-delete]]。
- **JS 批量接口发现**：从 chunk/bundle 中批量提取接口再逐个测试的方法见 [[web-generic-auth-js-api-discovery-unauth-pii-mass-export]] 与 [[pentest-recon-spa-chunk-js-api-param-reconstruction]]。
- **口令复用横向**：内网统一弱口令批量打 SSH/RDP/后台的卡见 [[pentest-lateral-movement-ping-sweep-ttl-weak-password-reuse]]；本卡是同一主机多端口多系统的口令复用。
- **上传 getshell**：本卡的 aspx 上传为系统本身允许脚本后缀的弱上传，手法通用；若上传有白名单，转看文件上传层。
- **加密 key**：若 `key` 为加密/编码值，可先用编辑页的“加密/解密”接口做 oracle 批量生成合法值，思路同 [[web-generic-auth-encrypted-id-edit-page-reencrypt-oracle-idor]]。

## 检测与防御

- **服务端鉴权**：每个页面与接口都校验会话与对象归属，编辑页从会话取用户 ID，不接受客户端传入的 `key`；后台路由不能只靠前端跳转保护。
- **最小化前端暴露**：未登录不返回后台页面与业务 JS；JS 中不写死包含用户主键的编辑路由，或对 ID 做服务端校验。
- **敏感数据控制**：编辑页按权限返回字段，手机号等 PII 脱敏；对批量遍历做频率限制与告警。
- **账号安全**：登录口启用验证码/失败锁定/风险识别；禁止跨系统复用同一口令，管理员账号定期轮换并启用 MFA。
- **检测**：同一 IP 短时间内遍历 `UserEdit.html?key=` 等自增参数；登录失败次数异常；同一账号在多个端口/系统先后登录；上传目录出现脚本文件。
