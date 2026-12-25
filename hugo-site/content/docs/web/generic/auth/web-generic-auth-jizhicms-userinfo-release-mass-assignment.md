---
id: web-generic-auth-jizhicms-userinfo-release-mass-assignment
title: 极致CMS 用户端资料/投稿未做字段白名单：userinfo 提交 jifen 即可改自己积分，release 提交 ishot/istop/istuijian 直接改文章属性
type: scenario
domain: web
path: web/generic/auth
technique: jizhicms-user-endpoint-mass-assignment
tags:
- php
- cms
- jizhicms
- mass-assignment
- authorization
- parameter-tampering
- logic-flaw
- code-audit
cve: []
severity: high
confidence: high
affected_versions: 极致CMS v1.7（原文审计对象版本；未给出修复版本与影响区间）
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1006
  verified_at: '2026-11-22T04:00:49+08:00'
  notes: 已对照原文与图23/25/26/29/30核对：userinfo 接口在正常资料表单末尾追加 jifen=1234 提交成功（图25 响应 alert 修改成功），后台会员积分由 1.00 变为 1234.00（图23/26）；release 接口追加 ishot=1（图29 抓包）后，后台内容列表该未审文章推荐栏显示 热（图30），与卡内 mass assignment 两处入口与危害一致。affected_versions 保留 v1.7（原文审计对象版本，未给修复区间，正确）；无 sources/source_url/文章ID；dedup top 为自身，IDOR 卡为 id 定位归属缺失，不同问题；dup-scan 无本篇 pair。未验证点：未复跑；istop/istuijian 举动同理但原文以 ishot 演示。
url: /docs/web/generic/auth/web-generic-auth-jizhicms-userinfo-release-mass-assignment/
draft: false
kb_aliases:
- 极致CMS 越权改积分
- jifen 参数篡改
- 文章 ishot 越权
- 参数覆盖 mass assignment
- 前台资料接口提权
---

## 一句话结论

极致CMS v1.7 的用户端 `user/userinfo` 与 `user/release` 都先 `$w=$this->frparam()` 取整个 POST 数组，只对白名单字段逐个重新过滤，然后直接 `Model::update()` 更新所有键。由于没有删除“用户不该提交的字段”，普通会员在修改资料时额外提交 `jifen=1234` 就能把自己的积分改成任意值；发布文章时额外提交 `ishot=1`/`istop=1`/`istuijian=1` 就能让未审核文章直接带上“热/顶/荐”属性。

## 原理

- **通用取参**：`frparam()` 无参时返回 `$this->_data`（整个请求数组的原始值）；控制器随后对 tel/username/email 等逐个调用 `frparam('x',1)` 覆盖为过滤后的值，但**没有把多余的键 unset**。
- **userinfo（积分）**：`Home/c/UserController.php::userinfo()` 中 `$w=$this->frparam();`，覆盖 tel/pass/sex/repass/username/email/litpic/signature 后仍是原始数组；随后 `$w=get_fields_data($w,'member',0)`（前台字段表 fail-open，未匹配字段原样保留）；最后 `M('member')->update(['id'=>$this->member['id']],$w)` 把 `$w` 所有键写回。后台管理员编辑会员的表单里本来就有 `jifen` 字段（`A/c/MemberController::memberedit` 会接收 `jifen`），但用户端接口没有排除它，于是 `jifen=1234` 直接生效。
- **release（文章属性）**：`release()` 同样 `$data=$this->frparam();` → `$w=get_fields_data($data,$w['molds'])` → `M($w['molds'])->update(['id'=>...],$w)`。文章状态字段 `ishot`（热）、`istop`（顶）、`istuijian`（荐）没有被列为用户可提交字段，但 extras 原样进入 UPDATE，用户可自行把待审核文章设为热门/置顶/推荐，绕过后台审核与运营逻辑。
- **为什么成立**：这是典型的 mass assignment——后端以“接收整个对象再逐字段覆盖”的方式处理请求，默认“用户只会提交表单里的字段”，却没有对最终写库对象做字段白名单/剔除，使管理员专属字段对普通用户开放。
- **危害**：积分可被任意篡改（影响兑换/付费/会员等级）；文章属性可被越权设置（影响首页排序、推荐位、审核流程），可与 SQLi/逻辑漏洞组合进一步放大。

## 触发条件

- 极致CMS v1.7（或同款用户端直接 `update($w)` 且未剔除字段的版本）。
- 攻击者拥有前台会员账号（userinfo/release 均需登录）。
- `jifen`、`ishot`、`istop`、`istuijian` 等字段在对应表中存在且更新逻辑未做字段校验（原文默认如此）。
- 前台允许投稿/资料修改功能可用。

## 利用步骤

1. 注册并登录前台会员，记录当前积分（后台可见 1 分）。
2. 修改资料并抓包（`POST /user/userinfo.html`），在表单末尾追加 `jifen=1234`，提交后响应“修改成功”。
3. 后台查看该会员积分已变为 1234（原文图 23-26）。
4. 发布一篇文章（`POST /user/release.html`），抓包后在末尾追加 `ishot=1`（或 `istop=1`/`istuijian=1`），提交。
5. 后台/前台列表可见该未审核文章已带“热/顶/荐”属性（原文图 27-30）。

## PoC

```http
POST /user/userinfo.html HTTP/1.1
Host: target
Cookie: PHPSESSID=<会员会话>
Content-Type: application/x-www-form-urlencoded

litpic=&file=&username=13011111111&tel=13011111111&email=333%40qq.com&sex=0&province=&city=&address=&password=&repassword=&signature=&submit=%E6%8F%90%E4%BA%A4&jifen=1234
```

```http
POST /user/release.html HTTP/1.1
Host: target
Cookie: PHPSESSID=<会员会话>
Content-Type: application/x-www-form-urlencoded

ajax=1&isshow=&molds=article&tid=2&title=hot&keywords=hot&litpic=&description=hot&body=%3Cp%3Ehot%3C%2Fp%3E&ishot=1
```

说明：原文在极致CMS v1.7 本地环境实测积分从 1 变为 1234、文章出现“热”属性（图 23-30）；未在真实目标复跑。

## 变体与关联

- 变体：可提交的越权字段不限于 `jifen`，`gid`（用户组）、`money`（余额）、`isshow`（显示状态）等表中字段都可能被同样提交；文章侧可提交 `istop/istuijian/ishot`，也可能覆盖 `member_id` 等归属字段（见 IDOR 卡）。
- 关联：[[web-generic-auth-jizhicms-release-article-idor-takeover]]（同样源于 release 全字段更新，但改 id 操作他人文章）；[[web-generic-sqli-jizhicms-user-update-fail-open-raw-post]]（同一 fail-open 数组还会造成 SQL 注入）。
- 边界：接口对 `$w` 做字段白名单/剔除、或对敏感字段单独校验后失效；管理员关闭前台投稿/资料修改时不可用。

## 检测与防御

- 检测：用户端请求中出现 `jifen`、`money`、`gid`、`ishot`、`istop`、`istuijian` 等非表单字段；UPDATE 语句中用户提交了管理员专属列；积分/文章属性异常变化与请求日志关联。
- 防御：服务端显式字段白名单（只允许用户可改字段），剔除/拒绝其它键；对积分、余额、用户组、审核状态等敏感字段由后台接口单独授权；不要把请求数组直接传给 `update()`。
