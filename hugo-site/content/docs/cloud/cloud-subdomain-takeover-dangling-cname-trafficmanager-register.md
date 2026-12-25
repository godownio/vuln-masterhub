---
id: cloud-subdomain-takeover-dangling-cname-trafficmanager-register
title: 云服务 CNAME 悬空子域名接管（subdomain takeover）：子域 CNAME 指向已释放云主机名，攻击者注册同名 Azure Traffic Manager 子域接管并获得同源任意 JS
type: scenario
domain: cloud
path: cloud
technique: cloud-cname-dangling-subdomain-takeover-reregister
tags:
- cloud
- subdomain-takeover
- cname
- dns
- azure
- traffic-manager
- phishing
- recon
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1337
  verified_at: '2026-12-16T23:37:33+08:00'
  notes: 已对照原文全文与图 01（隐身模式访问 learnt.micro****.com 显示 wAnyBug TEST、地址栏不安全）核对：两条 nslookup 记录（learnt.Micro****.Com→ldlearntest.trafficmanager.net→subdomain-takeover-msrc.wanybug.Com→47.52.101.203；www.dawine.com→dawinechinaweb.trafficmanager.cn→dawine1.chinacloudapp.cn→139.217.132.95）、shop.a.com/imA.cloud.com 模型、危害清单、aquatone-discover/takeover 命令与防御建议均与原文一致；原文未提 CVE 与受影响版本，未设 affected_versions；dedup 仅 self duplicate，related 候选（Meteor Galaxy、对象存储 Bucket 等）为不同云服务/不同机制，非同链；未独立复现。
url: /docs/cloud/cloud-subdomain-takeover-dangling-cname-trafficmanager-register/
draft: false
kb_aliases:
- 子域名接管
- 子域名劫持
- subdomain takeover
- CNAME 悬空
- trafficmanager.net 接管
- Azure Traffic Manager 子域注册
- aquatone-takeover
---

## 一句话结论

企业子域名常以 CNAME 指向云服务分配的 hostname（如 `xxx.trafficmanager.net`）；当对应云主机/服务下线或过期被释放、而 CNAME 没清理时，只要该云服务商允许用户注册同名 hostname，攻击者重新注册同名云主机并把内容指到自己站点，就能接管该子域——浏览器仍当它是受害域名的子域，攻击者由此获得同源任意 JS 执行（读非 HttpOnly Cookie、绕基于 Referer 的 CSRF 防护、钓鱼、WebRTC 探测内网等）。

## 原理

- **悬空 CNAME**：子域 `shop.a.com` 的 CNAME 指向云服务 `imA.cloud.com`；服务下线或云主机过期后 CNAME 仍然存在。若 `imA.cloud.com` 这个名字可被他人重新申请/注册，攻击者就“继承”了该 hostname 的解析权。
- **云服务商域名可注册（原文实例）**：`learnt.Micro****.Com` 的 DNS 链：
  ```text
  learnt.Micro****.Com              CNAME  ldlearntest.trafficmanager.net
  ldlearntest.trafficmanager.net    CNAME  subdomain-takeover-msrc.wanybug.Com
  subdomain-takeover-msrc.wanybug.Com  A   47.52.101.203
  ```

  其中 `trafficmanager.net`（Azure Traffic Manager）仍属厂商域名，用于其云服务，并允许用户注册自己的 `xxx.trafficmanager.net` 子域云服务；攻击者注册到悬空的 `ldlearntest.trafficmanager.net` 并把 endpoint 指到自己的站点，原业务子域就显示其内容（原文截图 `wAnyBug TEST`）。
- **通用模型**：A 公司域名 `a.com` 使用云服务 `cloud.com` 的主机 `imA.cloud.com`；运维把 `shop.a.com` 的 CNAME 设成 `imA.cloud.com`；某天服务停用（云主机被停掉或过期无人管理），但 CNAME 未改；攻击者在 `cloud.com` 申请到同名 `imA.cloud.com`，把页面改成 `hacked!` → 访问 `shop.a.com` 即显示 `hacked!`。
- **暴露面**：搜索引擎 `site:trafficmanager.net|trafficmanager.cn` 可找大量云服务域名；例如 `www.dawine.com` → `dawinechinaweb.trafficmanager.cn` → `dawine1.chinacloudapp.cn`。
- **为什么危害大**：被接管子域与主站同源、且常被 SSO/登录域信任，攻击者 JS 可：读非 HttpOnly Cookie（用户登录相关服务后访问该子域，Cookie 可被其 Web 后端获取）、操作 localStorage/sessionStorage/indexedDB；WebRTC 获取内网存活主机 IP/端口并进一步攻击内网；Node.js 后端或 Electron 类桌面框架下 XSS→RCE；XSS 蠕虫、键盘记录；绕过基于 Referer 的后端 anti-CSRF 校验（同域/兄弟/父子域 Referer 被信任）、self-XSS+CSRF 串联；html2canvas 截图；取后台前端代码构造请求；钓鱼/诱导下载/广告/挖矿/表单窃取/重定向/注销 DoS/应用层 DDoS；获取系统与浏览器信息；录音/摄像/定位（需授权）、读本地文件等。若存在泛解析 `*.a.com` 指向云主机，面更大。

## 触发条件

- 子域 CNAME 指向云服务分配的 hostname，且该云资源已释放/过期/停用，CNAME 未清理；
- 该云服务商允许重新申请/注册同名 hostname（原文例：Azure Traffic Manager 的 `xxx.trafficmanager.net` 可自定义注册）；
- 攻击者能注册到同名 hostname 并控制其解析内容；
- 子域在 DNS 中仍能解析（CNAME 链有效）。

## 利用步骤

1. 子域枚举后对候选做 `nslookup`/`dig` 并展开 CNAME 链，找指向云服务商域名（如 `*.trafficmanager.net`、`*.trafficmanager.cn` 等）的记录。
2. 浏览器隐身模式/直接访问该子域，若看到非原厂商内容或未注册页面，说明云资源已释放且可接管。
3. 在对应云服务商注册/申请同名 hostname，把内容指向自己的站点（原文：注册 `ldlearntest.trafficmanager.net`，CNAME 到 `subdomain-takeover-msrc.wanybug.com`）。
4. 再次访问原业务子域验证接管成功（显示攻击者页面）。
5. 评估同源影响：如目标为 SSO 单点登录（统一在 login.****.com 登录），用户登录相关服务后访问被接管子域，Cookie 可被读取/经其 Web 后端获取；进一步钓鱼、读 storage 等。
6. 工具化（原文）：aquatone 做资产发现 + 劫持扫描：

```bash
gem install aquatone
aquatone-discover --domain xx.com --thread 500
aquatone-takeover --domain xx.com --threads 500
```

## PoC

```text
$ nslookup learnt.Micro****.Com
Non-authoritative answer:
learnt.Micro****.Com               canonical name = ldlearntest.trafficmanager.net.
ldlearntest.trafficmanager.net     canonical name = subdomain-takeover-msrc.wanybug.Com.
Name:     subdomain-takeover-msrc.wanybug.Com
Address:  47.52.101.203
```

```text
$ nslookup www.dawine.com
Non-authoritative answer:
www.dawine.com                     canonical name = dawinechinaweb.trafficmanager.cn.
dawinechinaweb.trafficmanager.cn   canonical name = dawine1.chinacloudapp.cn.
Name:     dawine1.chinacloudapp.cn
Address:  139.217.132.95
```

```text
; 原理模型
shop.a.com  CNAME  imA.cloud.com   ; 云主机已停用/过期被释放，CNAME 未改
; 攻击者注册 imA.cloud.com 并放置页面 "hacked!" → 访问 shop.a.com 出现 "hacked!"
```

## 变体与关联

- 相关：[[cloud-object-storage-dangling-cname-bucket-takeover]]（对象存储 Bucket 删除后 CNAME 悬空、攻击者新建同名 Bucket 接管，属云存储版子域接管）、[[pentest-recon-saas-tenant-subdomain-shared-cname-fdns-enum]]（按共享 CNAME 目标枚举 SaaS 租户子域，可作 takeover 前资产面）、[[pentest-recon-wildcard-cname-baseline-a-record-frequency-filter]]（子域枚举中的泛解析/CNAME 基线过滤）。
- 变体：泛解析 `*.a.com` 指向云服务主机时暴露面扩大；其他云服务默认 hostname 同理（云服务商侧允许注册同名子域即可）。
- 边界：云服务商使用不可自定义的随机 hostname（如 `258ea2e57bca0.Acloud.com`）、云资源名字仍被保留未释放、CNAME 已清理或子域已删除时，不成立。

## 检测与防御

- 防御：提高资产管理能力（避免云服务过期/被关闭后被他人“抢注”）；可选用 hostname 不可自定义（随机 hash 值）的云服务商；若已被“抢注”，尽快重新设置该域名的 CNAME。
- 检测：定期枚举子域 CNAME 目标，核对是否指向已释放/未注册的云 hostname；用 aquatone-takeover 等做悬空 CNAME 扫描；对指向云服务商域名的子域做重解析复核。
- 影响缓解：Cookie 加 HttpOnly/SameSite；不要仅靠 Referer 做 CSRF 校验；SSO 主域与普通子域隔离。
