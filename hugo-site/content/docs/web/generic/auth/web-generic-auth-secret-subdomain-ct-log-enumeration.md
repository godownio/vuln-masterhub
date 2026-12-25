---
id: web-generic-auth-secret-subdomain-ct-log-enumeration
title: 私有文档以不可猜子域名作唯一访问控制：证书透明日志枚举子域直接读取秘密
type: scenario
domain: web
path: web/generic/auth
technique: secret-subdomain-access-control-ct-log-enumeration
tags:
- subdomain
- access-control
- security-by-obscurity
- certificate-transparency
- crt.sh
- recon
- private-link
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:28:51+08:00'
  notes: 已对照原文与图 02 核对：SecretShare 以每文档独立子域名为唯一访问控制、示例 g64aes8z.transparency.cybr.club 与“完全私密且无法被发现”文案均与截图一致；crt.sh 查父域枚举到 tve987yv.transparency.cybr.club 直接返回 flag，与原文一致；与 crt.sh 资产侦察类卡结论不同（访问控制设计缺陷），独立成立。未实际访问测绘站点。
url: /docs/web/generic/auth/web-generic-auth-secret-subdomain-ct-log-enumeration/
draft: false
kb_aliases:
- 子域名当私密链接
- SecretShare 子域名泄露
- 证书透明日志枚举私有文档
- crt.sh 枚举子域
- 随机子域名访问控制缺陷
- 不可猜链接被 CT 日志泄露
---

## 一句话结论

当应用把"每个私有文档一个随机子域名（如 `a1b2c3d4.transparency.cybr.club`）"作为文档保密性的**唯一**访问控制、并宣称"只有持有链接的人才能访问、文档完全私密不可发现"时，这个前提不成立：子域名要提供 HTTPS 就必须由公开 CA 签发证书，而每张证书的域名会进入公开、只追加的证书透明（Certificate Transparency）日志；用 crt.sh 查询父域即可枚举出所有文档子域名，逐个访问即读到本应"不可发现"的私有文档（本案直接拿到 flag）。

## 原理

- 证书透明（CT，RFC 6962）要求公开信任的 CA 把签发的每张证书提交到多个公开日志，浏览器校验证书时会检查 SCT（签名证书时间戳）；因此**公开 CA 证书里的所有 dNSName/SAN 都会永久、公开可查**。
- 应用对每个文档使用独立子域名并单独申请证书（或为每个子域跑独立 vhost）时，每个文档名都会成为一条 CT 记录；crt.sh 等聚合服务提供按域名的查询与 JSON 接口，攻击者不需要字典爆破即可拿到全量子域列表。
- "随机子域名"只是 128 位随机数带来的不可猜测性，属于 security by obscurity：一旦名字被任何公开渠道（CT、被动 DNS、搜索引擎、Referer、日志、邮件链接）记录，保密性即失效。
- 该应用首页的示例文档 `g64aes8z.transparency.cybr.club` 已经暴露了"文档=子域名"的设计；对父域查 CT 日志找到另一个文档子域 `tve987yv.transparency.cybr.club`，直接 GET 即返回 flag。
- **为什么成立**：访问控制必须是服务端可验证的认证/授权（口令、签名 URL、会话），而不是"名字难猜"。CT 日志把名字变成了公开可枚举的资产清单。

## 触发条件

- 私密资源（文档/租户/分享页）以随机子域名区分，且该子域是唯一门槛（无登录、无 token 校验）。
- 子域名通过公开 CA 签发证书并启用了 CT（现代浏览器要求的默认形态）。
- 父域名已知或可从示例链接/证书推断。
- 目标私有子域仍在线且内容敏感。

## 利用步骤

1. 从应用首页/示例链接识别设计：文档地址是 `<随机串>.<父域>`，且宣称"不可发现"。
2. 查询证书透明日志：`https://crt.sh/?q=%25.<父域>&output=json`（或网页版），收集 `name_value` 中的子域名，去重、过滤通配符。
3. 对候选子域逐个发起请求（先 HEAD 再 GET），观察是否返回私有文档内容。
4. 本案命中 `tve987yv.transparency.cybr.club` 直接返回 flag。
5. 也可用被动 DNS/子域数据集（SecurityTrails、VirusTotal、FOFA 等）交叉补齐未走公开 CA 的子域。

## PoC

```bash
# 1) 查证书透明日志，收集父域下所有证书中的域名（示意，未执行）
curl -s 'https://crt.sh/?q=%25.transparency.cybr.club&output=json' \
  | jq -r '.[].name_value' | sort -u

# 2) 访问枚举到的私有文档子域
curl -s 'https://tve987yv.transparency.cybr.club/'
```

（域名与 flag 来自原文，未实际访问。）

## 变体与关联

- 泄露渠道变体：CT 之外还有被动 DNS、搜索引擎收录、分享链接的 Referer 外泄、聊天工具预览抓取、DNS 证书（CAA/NSEC 遍历）等。
- 设计变体：随机文件路径/不可猜分享码（`/d/<uuid>`）同理——若 URL 就是唯一凭据，会经 Referer、日志、缓存、搜索引擎泄露。
- 关联：crt.sh 用于常规资产发现的工程化用法见 [[pentest-recon-edge-domain-icp-filing-crtsh]]（本卡重点不是扩资产，而是"子域名=访问控制"这一设计被 CT 日志击穿）；不可猜子域名做 Host 碰撞的用法见 [[pentest-recon-unresolved-subdomain-c-segment-host-collision]]。
- 局限：若私有文档不单独签发公开证书（共享通配符证书且路由在后端按 Host 区分），CT 日志不会直接列出文档名，此时需其他泄露渠道。

## 检测与防御

- 检测（攻防视角）：对自家域名做 CT 监控，发现不应存在的子域证书；私有文档子域出现非授权来源访问。
- 防御：私有文档必须做真正的认证/授权（会话、签名 URL 带有效期与权限、服务端 ACL）；不要把"随机子域名/随机路径"当访问控制；使用通配符证书并让所有文档共享入口，按后端鉴权路由；敏感内容禁止被搜索引擎收录并对分享链接设置时效与撤销。
