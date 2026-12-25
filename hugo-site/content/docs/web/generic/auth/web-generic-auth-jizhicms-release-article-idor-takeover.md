---
id: web-generic-auth-jizhicms-release-article-idor-takeover
title: 极致CMS release 更新文章只按 id 定位、未校验 member_id：用户改包把任意文章改为自己的（接管/下架/改内容）
type: scenario
domain: web
path: web/generic/auth
technique: jizhicms-release-article-idor-takeover
tags:
- php
- cms
- jizhicms
- idor
- authorization
- broken-access-control
- logic-flaw
- code-audit
cve: []
severity: medium
confidence: high
affected_versions: 极致CMS v1.7（原文审计对象版本；未给出修复版本与影响区间）
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1006
  verified_at: '2026-11-22T04:00:51+08:00'
  notes: 已对照原文与图31/33/34/35/36核对：release 展示分支 find 同时限定 id+member_id、提交分支 update 仅以 id 为条件（无归属校验）；图31 编辑自己 id=29 文章、图33 我的投稿无目标文章、图34 将 id 改为 13 提交返回修改成功、图35 后台该文章变为未审/顶、图36 攻击者我的投稿新增该文章，与卡内接管/下架描述一致。affected_versions 保留 v1.7（原文审计对象版本，未给修复区间，正确）；无 sources/source_url/文章ID；dedup top 为自身，mass assignment 卡为字段越权、本卡为对象归属缺失，均保留；dup-scan 无本篇 pair。未验证点：未复跑；图32 为过程截图按策略性未读。
url: /docs/web/generic/auth/web-generic-auth-jizhicms-release-article-idor-takeover/
draft: false
kb_aliases:
- 极致CMS 文章越权修改
- release id 越权
- 文章接管
- IDOR 文章归属
- 用户投稿越权
---

## 一句话结论

极致CMS v1.7 前台文章编辑/发布接口 `Home/c/UserController.php::release()` 在提交更新时用 `M($w['molds'])->update(['id'=>$this->frparam('id')], $w)` 定位记录，只把 `id` 转成整数、没有附加 `member_id = 当前用户` 的归属条件；普通会员抓包把自己的文章 id 改成任意其他用户的文章 id 再提交，即可修改/接管对方文章（原文实测文章从对方“我的投稿”消失并出现在攻击者列表中）。

## 原理

- **正常编辑展示有归属校验，更新没有**：`release()` 在 GET 展示编辑页时用
  `$this->data = M($molds)->find(['id'=>$this->frparam('id'),'member_id'=>$this->member['id']]);`
  同时限定 id 与本人 member_id；但 POST 提交更新分支只执行
  `$a = M($w['molds'])->update(['id'=>$this->frparam('id')], $w);`
  ——`$conditions` 里只有 `id`，没有任何 `member_id`/权限判断。
- **`$w` 来自原始请求**：`$data = $this->frparam();` 取整个 POST 数组，经 `get_fields_data($data,$w['molds'])`（前台 fail-open）后原样进入 `update()`；更新语句形如 `UPDATE jz_article SET member_id='<当前用户>', title='...', ... WHERE id = '<任意 id>'`。用户端提交路径会把发布者/内容字段一并写回，因此把 id 换成他人文章后，该文章被改写为攻击者的投稿（同时对方列表失去该文章）。
- **为什么成立**：控制器把“编辑页只能打开自己的文章”误当成“更新也只能改自己的文章”；展示阶段的对象级权限校验（member_id）没有复用到写操作，属于典型的 IDOR / 对象级授权缺失。
- **危害**：任意文章被接管、改标题/内容/状态（可把已发布文章改回待审核、改成违规内容、篡改他人稿件），可造成内容劫持与业务数据完整性破坏；与 mass assignment 卡结合还能覆盖 `member_id`/状态字段。

## 触发条件

- 极致CMS v1.7（或同款 release 更新只按 id 定位、不校验归属的版本）。
- 攻击者拥有前台会员账号，且至少发布过一篇文章以进入编辑页（原文要求“发表过文章，不需要审核”）。
- 目标文章 id 存在（可枚举，文章 id 连续/可预测）。
- 前台投稿功能开启。

## 利用步骤

1. 注册会员并发布一篇文章，进入“我的投稿 → 编辑”页面。
2. 抓取保存请求（`POST /user/release.html`），记录原始 `id`。
3. 把 `id` 改成目标文章 id（例如从 29 改成 13），其余字段保持/按需修改，提交。
4. 刷新后台与“我的投稿”：目标文章从原作者的列表消失，出现在攻击者的投稿列表中（原文图 31-36）。
5. 也可同时修改标题/正文/`ishow` 等字段，实现内容篡改或强制下架（改回未审核状态）。

## PoC

```http
POST /user/release.html HTTP/1.1
Host: target
Cookie: PHPSESSID=<会员会话>
Content-Type: application/x-www-form-urlencoded

ajax=1&id=13&isshow=0&molds=article&tid=2&title=1&keywords=1&litpic=&description=1&body=%3Cp%3E1%3Cbr%2F%3E%3C%2Fp%3E
```

说明：原请求中 `id=29` 为攻击者自己的文章，改成 `id=13`（他人文章）提交后生效；原文在本地环境实测（图 31-36）。未在真实目标复跑。

## 变体与关联

- 变体：`molds` 参数控制 `M($w['molds'])` 的表名，可尝试跨模型（商品/文章等）改数据；`id` 可批量枚举（Intruder）。
- 关联：[[web-generic-auth-jizhicms-userinfo-release-mass-assignment]]（同接口全字段更新的越权属性篡改）；[[web-generic-sqli-jizhicms-user-update-fail-open-raw-post]]（同一更新路径的 SQL 注入）。
- 边界：修复版本在 update 条件中加入 `member_id`（或统一在模型层做归属校验）后失效；文章 id 不存在/已删除时更新无效果。

## 检测与防御

- 检测：`/user/release.html` 的 POST `id` 与当前会话用户的文章列表不匹配；同一账号短时间内提交多个不同 `id`；文章 `member_id`/状态在非本人操作下变化；原作者的投稿列表异常减少。
- 防御：所有对象级写操作在 SQL 条件中同时约束 `id` 与 `member_id`（或先查后验）；控制器统一做归属校验，不只依赖展示页；对 `id` 参数做资源归属审计与日志；敏感状态字段由后台审核接口维护。
