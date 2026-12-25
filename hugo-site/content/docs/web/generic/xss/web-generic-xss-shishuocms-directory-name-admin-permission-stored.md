---
id: web-generic-xss-shishuocms-directory-name-admin-permission-stored
title: shishuocms 目录名称未实体编码：新增目录名存 script，管理员权限页目录列表渲染触发后台存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: shishuocms-directory-name-admin-permission-stored-xss
tags:
- xss
- stored-xss
- java
- cms
- admin
- directory-name
- source-audit
- shishuocms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1064
  verified_at: '2026-12-11T12:51:17+08:00'
  notes: 已对照原文与20张图核对：目录名称字段存script、管理员权限页目录列表原样渲染执行、弹窗显示cookie（图11-13）、文章编辑处实体编码拦截（图10）均一致；无来源URL泄漏；原文未标版本
url: /docs/web/generic/xss/web-generic-xss-shishuocms-directory-name-admin-permission-stored/
draft: false
kb_aliases:
- 师说CMS 目录名 XSS
- 后台目录列表存储型 XSS
- 管理员权限 目录删除 XSS
- 文章编辑器实体编码但目录名未过滤
---

## 一句话结论

shishuocms 的文章编辑会用实体编码拦截 XSS，但后台“目录列表 → 添加目录”的目录名称字段没有任何过滤/编码，把 `<script>alert(document.cookie)</script>` 存为目录名后，只要管理员打开“管理员管理 → 管理员权限”页面，目录下拉/权限列表在渲染目录名时原样输出并执行脚本，形成后台存储型 XSS（原文实测弹出 Cookie）。

## 原理

- **存储点**：后台“目录列表”页的“添加目录”表单（目录名称、英文名称、父级标签等）把目录名称原样入库（folder 表）；页面右侧子目录列表与后续管理页都会展示该名称。
- **触发点与执行面**：管理员管理 → 管理员权限页会把所有目录名渲染进“目录”下拉与管理员权限列表（每条目录带“删除”操作）。此处输出未做 HTML 实体编码，`<script>...` 被浏览器当作脚本节点执行；原文分别存入了 `<script>alert('XSS');</script>` 与 `<script>alert(document.cookie);</script>`，打开该页即弹窗显示 Cookie（截图 12/13）。
- **为什么文章编辑区打不进**：原文测试文章编辑内容时，`<`/`>` 等被服务端实体编码为 `&lt;script&gt;`，前端 jQuery 1.10.2 渲染也未能绕过；而目录名称字段走的是另一条入库/渲染路径，缺少同样的编码处理，属“某处做了全局防护、某个管理功能漏掉”的典型。
- **危害**：脚本在管理员会话的后台域内执行，可读取非 HttpOnly 的 Cookie/页面数据、代替管理员发起后台操作（例如再配合无 Token 的添加管理员接口创建账号），或把 payload 存入更持久的位置；因执行面在后台且需管理员访问触发，按中危记录。
- **版本**：原文未标注具体版本（项目为 gitee 上的老系统），不设 affected_versions。

## 触发条件

- 攻击者可写入目录名称（后台账号或伪造请求；原文为后台自身功能）。
- 管理员会访问“管理员权限”页且页面渲染未编码的目录名。
- 浏览器未启用会阻断内联脚本的 CSP；会话 Cookie 若为 HttpOnly 则无法直接窃取 Cookie，但页面内操作型利用仍成立。

## 利用步骤

1. 登录后台，进入“目录列表”，在“目录名称”填入 XSS payload（如 `<script>alert(document.cookie)</script>`），保存新目录。
2. 让管理员（或自己以管理员身份）进入“管理员管理 → 管理员权限”页。
3. 页面渲染目录下拉/权限列表时脚本执行，弹窗显示当前 Cookie，证明存储型 XSS 成立。
4. 可替换为窃取数据、自动提交后台请求或与其他 CSRF/上传问题组合的 payload。

## PoC

```text
目录名称: <script>alert(document.cookie)</script>
英文名称: caigo
父级标签: 根目录
目录状态: 显示
目录审核: 不需要
→ 保存后，管理员打开 /manage/admin/manage.htm（管理员管理→管理员权限）触发
```

```html
<!-- 等价最小 payload -->
<script>alert(document.cookie)</script>
```

## 变体与关联

- 与本库其他 CMS 后台存储型 XSS 卡同类（文章标题/留言/日志等存储点），本卡差异点是“目录名称”这一后台管理字段，由管理员权限页的目录列表渲染触发。
- 可与无 CSRF Token 的后台添加管理员接口组合：XSS 在管理员上下文里自动提交表单，绕过“需要诱导点击 CSRF 页面”的交互前提。
- 若页面后续改用 jQuery `.html()` 或模板自动转义，触发条件会变化，需重新验证。

## 检测与防御

- 检测：目录名称等后台管理字段出现 `<script`、`onerror=`、`javascript:` 等特征；管理员权限页渲染目录名时出现脚本执行告警；存储层出现带标签的目录名。
- 防御：所有输出点统一 HTML 实体编码（含下拉 option、列表、属性上下文）；输入侧对目录名做白名单/长度限制；设置 CSP 与 HttpOnly Cookie；对后台管理接口统一加 CSRF Token。
