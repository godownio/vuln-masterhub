---
id: web-generic-file-upload-flash-sfupload-no-path-review-attachment-download-leak
title: Flash swfupload 上传点抓不到流量也无回显路径：按业务角色建两个账号走审核流程，从主管审核页附件下载/另存为得到 WebShell 路径
type: scenario
domain: web
path: web/generic/file-upload
technique: flash-sfupload-review-attachment-download-leak-upload-path
tags:
- web
- file-upload
- flash
- swfupload
- business-logic
- upload-path
- pentest
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1357
  verified_at: '2026-12-17T10:56:44+08:00'
  notes: 已对照原文全文与 9 张截图核对：Flash 提示页、登录界面、swfupload 上传（选择文件 mayun.jspx、文件上传成功弹窗、Burp 无流量）、角色层级（董事长/调剂委员会/总经理/财务/部门主管/柜员/业务员/调查人员）、新建 a=业务员 与 b=部门主管 两账号、审核页附件名称 1505837623449x.jsp 与附件下载另存为/提示框完整路径、三次遇到同类问题的经验均与原文/截图一致；原文未给受影响版本，affected_versions 保持省略；CVE 无；domain=web 与 path 首段一致；无比赛名/题目名/靶场名/来源 URL/文章 ID；未在本机复跑。
url: /docs/web/generic/file-upload/web-generic-file-upload-flash-sfupload-no-path-review-attachment-download-leak/
draft: false
kb_aliases:
- 鸡肋上传点
- swfupload 上传路径
- 审核页附件下载 路径
- Flash 上传 bp 抓不到
- 业务审核流程 上传路径
- 附件另存为 泄露路径
---

## 一句话结论

遇到一个对后缀不限制、但基于 Flash swfupload 的上传点：Burp 抓不到请求、页面也没有回显路径，上传成功却不知道文件落在哪（「鸡肋上传点」）。此时按业务逻辑反推——系统里管理员并不负责录入信息，上传点是给业务员录入客户资料用的、上传的附件最终由部门主管在审核页面查看——于是自己新建一个业务员账号 a 和一个部门主管账号 b，用 a 录入并上传 shell 文件，再用 b 登录审核该记录，从审核页的「附件名称 / 附件下载 → 另存为对话框」里拿到附件的完整落盘路径，WebShell 路径就到手了。

## 原理

- **上传点是「鸡肋」的原因**：录入表单的「选择文件」是 Flash 的 swfupload 组件，文件以流的方式上传，流量不经浏览器常规表单——Burp 代理抓不到、开发者工具 Network 里也看不到；上传完只弹「文件上传成功！」，不回显路径。只凭上传本身，既无法证明文件真的落盘成 WebShell，也无法拿到访问地址。
- **业务逻辑反推**：后台用户角色有管理员（超级管理员）、董事长、调剂委员会、总经理、财务、部门主管、柜员、业务员、调查人员等层级；业务流程是「业务员/调查人员录入客户信息（含附件）→ 部门主管人员审核信息」。管理员并不录入信息，却在管理员后台看到这个录入/上传入口，多半是权限配置问题——真正的消费方是「审核」页面。
- **用双角色账号走通闭环**：在用户管理里新建业务员账号 a 和部门主管账号 b（角色勾选）；a 登录后在录入页面填写信息并上传 shell 文件（如 `mayun.jspx`，后缀不限）提交；b 登录后在审核列表打开该条记录，审核页签里列出「附件名称」，点「附件下载」弹出另存为对话框（文件名 `1505837623449x.jsp`），随后提示框里直接显示了完整路径 `.../1505837623449x.jsp`——上传路径由此泄露。
- **为什么成立**：系统既然保存了上传文件，就一定会在某个功能里消费它（审核、下载、预览、展示）；消费页面往往要显示文件名/下载链接/物理路径。理解业务角色与流程、用不同角色走完业务闭环，就能从消费点反查上传路径。
- **经验**：原文作者称这是第三次遇到同样问题（第一次是学校学分管理系统：系统直接返回路径，修复时删掉返回路径后仍可从别处拿；第二次是某 App：找不到上传路径直接提交被驳回）。「要相信系统既然给上传了，那么一定是会用到上传的这个文件的」。

## 触发条件

- 上传点允许危险后缀（如 `.jspx`）且文件落在 Web 可访问/可解析的目录。
- 上传组件不回显路径（Flash/swfupload 流式上传，代理抓不到）。
- 系统存在消费该附件的业务流程（审核、查看、下载、预览），且页面/接口会暴露附件名或路径。
- 能创建或获得不同角色的账号，可以走通「提交 → 审核」流程。

## 利用步骤

1. 后台录入表单发现上传点：可传任意后缀（`.jspx`），提示「文件上传成功！」，但 Burp/DevTools 看不到流量与路径。
2. 查看用户管理/角色：列出董事长、总经理、部门主管、业务员、调查人员等；推断该录入上传属于业务员/调查人员，附件由部门主管审核查看。
3. 新建业务员账号 a（角色=业务员）与部门主管账号 b（角色=部门主管）。
4. 登录 a：填写录入信息并在「选择文件」上传 shell（如 `mayun.jspx`），提交。
5. 登录 b：打开该条记录的审核页 → 审核信息页签 → 查看「附件名称」→ 点「附件下载」→ 另存为对话框/提示框里拿到完整路径（形如 `.../1505837623449x.jsp`）。
6. 按路径拼出 Web 地址访问/连接 WebShell。

## PoC

无自动化 PoC，手工流程与证据要点：

```text
[上传] 录入表单 → 选择文件 mayun.jspx → 上传 → 提示「文件上传成功！」（Burp 无流量、无路径回显）
[建号] 用户管理 → 新增：a=业务员；b=部门主管
[提交] 登录 a → 录入信息 + 上传 mayun.jspx → 提交
[取路径] 登录 b → 审核该记录 → 附件名称: 1505837623449x.jsp
         → 点「附件下载」→ 另存为文件名 1505837623449x.jsp → 提示框显示完整路径 .../1505837623449x.jsp
```

## 变体与关联

- 其它「上传后找路径」手法：[[web-generic-file-upload-get-endpoint-returns-upload-path]]（成功后改 GET 同接口拿回 headpic 字段路径）、[[web-generic-file-upload-date-md5-filename-size-path-prediction]]（按命名规则预算路径）、[[web-generic-file-upload-blind-timestamp-filename-bruteforce]]（时间戳命名盲爆）、[[web-generic-file-upload-editor-thumbnail-404-original-path-hidden-field]]（缩略图 404 + 隐藏字段取原图路径）、[[web-generic-file-upload-aspnet-test-upload-illegal-char-path-leak-traversal]]（报错泄露物理路径）。
- 同组件相关：[[web-generic-file-upload-swfupload-ajax-src-unlink-upload-php]]（swfupload 示例脚本缺陷）。
- 变体：无审核流程时，可看导出/报表/详情页/邮件通知里的附件链接；或从下载接口、对象存储 key 反推路径。
- 边界：上传文件不被任何页面展示/下载、或附件只存对象存储且无回显时，该手法取不到路径；管理员权限下能看到上传点本身是权限配置缺陷（任何登录角色都能进入录入表单时更易利用）。

## 检测与防御

- 权限控制：按角色最小权限开放录入/上传功能，管理员后台不显示与其职责无关的录入上传入口；业务员与审核人角色分离并审计。
- 上传与存储：统一限制可上传后缀白名单；上传后由服务端生成随机名、存对象存储/不可执行目录；禁止上传目录脚本解析。
- 路径防泄露：附件下载走鉴权接口 + 短时签名 URL，不回显服务器物理路径（HTTP 头/弹窗/另存为名都不带服务器路径）。
- 检测：上传目录出现可解析脚本后缀；审核/下载接口被高频访问异常。
