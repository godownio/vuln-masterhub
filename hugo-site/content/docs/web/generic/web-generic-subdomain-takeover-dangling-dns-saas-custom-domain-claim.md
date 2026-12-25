---
id: web-generic-subdomain-takeover-dangling-dns-saas-custom-domain-claim
title: 子域名劫持：子域 DNS 仍指向已弃用的第三方 SaaS 自定义域名（GitHub Pages 404 页），在服务上重新声明同名域名即接管子域
type: scenario
domain: web
path: web/generic
technique: subdomain-takeover-dangling-dns-saas-custom-domain-claim
tags:
- subdomain-takeover
- dangling-dns
- dns
- saas
- github-pages
- a-record
- cname
- recon
- phishing
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1436
  verified_at: '2026-12-20T19:20:10+08:00'
  notes: 已对照原文与 11 张图核对：host/whois 看到 GitHub Pages 自定义域名 IP（192.30.252.153/154，OrgName GitHub, Inc.）、404 页指纹（图 01）、Custom domain 声明（图 02）、接管后青蛙图（图 03）；子域枚举（Sublist3r/SubFinder/Altdns/Commonspeak/massdns、通配符检测、EyeWitness/meg）、host 报错但 dig 可见死记录的提醒、报告取证（HTML 注释隐蔽标记）均与原文一致；图 05/06 中的第三方站点示例（DNS Dumpster/Sublist3r 输出）未写入卡内（仅提平台/工具名）；PoC 为原文命令摘录，未实测
url: /docs/web/generic/web-generic-subdomain-takeover-dangling-dns-saas-custom-domain-claim/
draft: false
kb_aliases:
- 子域名劫持
- 子域接管
- subdomain takeover
- dangling DNS takeover
- GitHub Pages 子域接管
- SaaS 自定义域名悬空
- 悬空 DNS 记录接管
- 子域劫持基础
---

## 一句话结论

当某个子域的 DNS 记录（A/CNAME/别名）仍指向第三方托管服务的共享入口或自定义域名地址、而对应的托管内容已被原主释放（悬空）时，若该服务允许其他账户重新声明这个域名，攻击者就能在自己的账户里把该子域加为自定义域名，让服务用攻击者的内容响应目标子域的访问——即「子域名劫持」。原文以 GitHub Pages 为例：`subdomain.example.com` 的 A 记录指向 GitHub Pages 的自定义域名 IP，访问返回 GitHub Pages 的 404 页，把自己的仓库加上 `subdomain.example.com` 自定义域名后即在该子域上提供任意内容。

## 原理

- **DNS 记录残留**：目标组织曾用第三方 SaaS 托管某个子域，配置了指向该服务共享入口的 CNAME，或指向服务「自定义域名 IP」的 A 记录。服务下线/仓库删除/账户注销后，DNS 记录没有清理，子域仍解析到该服务。
- **SaaS 按域名声明路由**：第三方托管服务按请求的 Host/所绑定的自定义域名把流量路由到对应租户的内容。只要没有租户声明该域名，这个域名在服务侧就是「无人认领」的；第一个把它加到自定义域名设置里的账户就会得到它。
- **攻击者如何声明（GitHub Pages）**：原文实测中 `host subdomain.example.com` 返回 GitHub Pages 的自定义域名 IP `192.30.252.153`、`192.30.252.154`，`whois 192.30.252.153 | grep OrgName` 显示 `GitHub, Inc.`；访问子域返回 GitHub Pages 的 404（「Page not found · GitHub Pages / File not found」）。在自己 GitHub 仓库的 GitHub Pages 设置里把 `subdomain.example.com` 填进 Custom domain 并保存后，页面显示站点发布于 `http://subdomain.example.com/`，访问该子域即显示攻击者仓库的内容（原文放了一张青蛙图片作为证明）。
- **为什么是安全问题**：浏览器地址栏显示的是目标组织的合法域名，页面内容却由攻击者控制，可用于钓鱼、恶意下载、挂马、SEO 污染；更关键的是它继承了该域名下的同源信任（同域 Cookie、CORS/OAuth/CSP 等白名单，见变体与关联）。
- **不是所有服务都能劫持**：原文提醒，某些服务会同时校验 HTTP 与 HTTPS 响应，某些应用可能根本不受劫持攻击；能否接管取决于「DNS 悬空 + 服务允许未验证地重新声明该域名」。
- **死记录不代表不能劫持**：原文引用别人的研究指出，`host` 命令可能报错，但 `dig` 会揭示仍然存在的悬空记录（指向未认领服务的 CNAME/A），所以判定时应以 `dig` 的完整记录为准，不要因为 `host` 失败就放弃。

## 触发条件

- 目标子域的 DNS 仍指向第三方托管/云服务的共享入口（CNAME）或自定义域名地址（A/别名），但该服务侧的租户资源/域名声明已经释放。
- 该第三方服务按 Host/自定义域名绑定路由，且允许新账户声明这个域名（有的要 DNS/文件所有权验证，有的不做验证）。
- 攻击者能注册该服务账户并完成声明（部分服务可能需要付费方式或等待生效）。
- 子域仍可解析（`dig` 能看到记录），且没有被其他机制（CAA、私有化托管、代理层 Host 校验等）阻断。

## 利用步骤

1. **子域枚举（爬取）**：被动收集。原文列举的来源包括 DNS 聚合站点（如 DNS Dumpster、VirusTotal）、搜索引擎、SSL/TLS 证书、以及目标自己的 Git 仓库、CSP 响应头、页面源码、issue 跟踪器等——「来源列表是无穷无尽的」。Sublist3r/SubFinder 这类工具会把多家搜索引擎、证书、DNS 聚合站的结果并起来。
2. **子域枚举（暴力）**：用词表逐个探测解析。先测通配符：`host randomifje8z193hf8jafvh7g4q79gh274.example.com`（随机不存在的名字），若能解析说明目标启用了泛解析，暴力枚举结果会大量误报，需过滤。可为目标做指纹识别去定制词表（原文常用 `jira`、`git` 等关键字），或用 Altdns 做递归置换、Commonspeak 从公共数据集生成词表、massdns 配 subbrute 高速解析：

   ```bash
   $ ./scripts/subbrute.py lists/names.txt example.com | ./bin/massdns -r lists/resolvers.txt -t A -o S -w results.txt
   ```

3. **过滤存活子域**：爬取结果常有过期主机，原文用 `host` 逐个判断并写入 `live.txt`：

   ```bash
   while read subdomain; do
   if host "$subdomain" > /dev/null; then
   echo "$subdomain" >> live.txt
   fi
   done < subdomain-list.txt
   ```

   对 `host` 报错但可疑的死记录，再用 `dig` 复核（见原理）。
4. **指纹识别第三方服务**：对存活子域 `host` 看 A 记录并 `whois <ip>` 看 OrgName（原文示例落到 GitHub），或看 CNAME 后缀是否属于常见 SaaS 共享入口；再用浏览器/curl 访问，看是否是该服务的默认 404 / 未配置页（GitHub Pages 的 404 页即典型指纹）。原文建议批量概览时用 EyeWitness 截图或 meg 抓取顶级目录文本后 grep 关键字：

   ```bash
   $ ./EyeWitness -f live.txt -d out --headless
   $ meg -d 10 -c 200 / live.txt
   ```

5. **确认可声明**：在对应服务上尝试把该子域加为自定义域名（GitHub Pages：仓库 Settings → GitHub Pages → Custom domain 填子域 → Save，显示 published 即成功）。若服务提示域名已被占用/需要验证，则放弃或另找。
6. **验证控制并取证**：访问 `http://subdomain.example.com` 确认显示自己的内容。原文建议报告时不要在首页放显眼内容，可在 HTML 注释里留一条隐蔽标记并指向一个隐藏路径的 HTML 文件来证明控制；先拿授权再扩大验证影响。
7. **扩大影响面**：查看主站及其他页面是否从该子域加载资源（二阶劫持）、该子域是否被主站 Cookie 作用域/CORS/OAuth/CSP 等信任（见关联卡），按授权范围验证。
8. **报告与清理**：提交证据后按流程释放/下线所声明的内容。

## PoC

```text
$ host subdomain.example.com
subdomain.example.com has address 192.30.252.153
subdomain.example.com has address 192.30.252.154
$ whois 192.30.252.153 | grep "OrgName"
OrgName: GitHub, Inc.
```

```text
# 访问子域 → GitHub Pages 404（Page not found · GitHub Pages / File not found）
# 在自己的 GitHub 仓库 Settings → Pages → Custom domain 填入 subdomain.example.com → Save
# GitHub Pages 返回：Your site is published at http://subdomain.example.com/
# 再访问 http://subdomain.example.com/ → 显示自己仓库的内容（原文用一张青蛙图片证明）
```

```text
# 死记录复核（host 报错不代表没记录）
$ host deadsub.example.com     # 可能失败/无输出
$ dig deadsub.example.com      # 仍可能看到悬空 CNAME/A
```

说明：原文只给出 GitHub Pages 的实测流程与截图（含 404 页、Custom domain 设置页、接管后页面），上述 IP 是原文当时的示例值，可能随服务商变更；死记录一组为命令示意，原文未给输出。未在本地复现。

## 变体与关联

- **同族子域接管**：Meteor Galaxy 悬空子域接管 [[web-generic-meteor-galaxy-dangling-subdomain-takeover]]；云服务 CNAME 悬空重新注册 [[cloud-subdomain-takeover-dangling-cname-trafficmanager-register]]；对象存储 Bucket 删除后 CNAME 悬空 [[cloud-object-storage-dangling-cname-bucket-takeover]]；悬空 A 记录向主机商重新租回旧 IP [[cloud-subdomain-takeover-dangling-a-record-provider-ip-reclaim]]；僵尸 NS 委派劫持 [[pentest-initial-access-dns-zombie-ns-delegation-host-reclaim-hijack]]。
- **服务变体**：任何「DNS 指向共享入口/自定义域名 + 服务允许重新声明」的组合都适用（原文引用的系列报告提到 Heroku、GitHub、Desk 等服务曾出现子域名劫持案例），判定与利用方式类似，只是声明入口不同。
- **二阶子域名劫持**：被劫持的子域不必属于目标，只要目标的页面从它加载脚本即可形成存储型 XSS [[web-generic-xss-second-order-subdomain-takeover-thirdparty-script]]。
- **接管后的信任放大**：父域 Cookie 写入与会话固定 [[web-generic-auth-cookie-subdomain-takeover-parent-domain-cookie-plant]]、CSP 白名单绕过 [[web-generic-xss-csp-whitelist-hijacked-subdomain-script]]、OAuth 回调白名单 [[web-generic-oauth-redirect-whitelist-hijacked-subdomain-token-theft]]、CORS 子域白名单 [[web-generic-cors-wildcard-subdomain-predomain-credentials-read]]、点击劫持 [[web-generic-clickjacking-allow-from-hijacked-subdomain]]、密码管理器子域自动填充 [[web-generic-auth-password-manager-subdomain-autofill-credential-theft]]、邮件拦截 [[web-generic-subdomain-takeover-email-interception-inbound-parse]]。
- **枚举误报治理**：[[pentest-recon-subdomain-enum-false-positive-hardening]]（严格验证解析、泛解析过滤）。
- **边界**：服务要求域名所有权验证（DNS TXT/文件/HTTP）且原主未留下可验证的悬空记录时会失败；`host` 报错的死记录需 `dig` 确认之前不能下结论。

## 检测与防御

- **DNS 资产治理**：定期导出全部子域与其 A/CNAME/别名记录，检查是否指向第三方共享入口或已不再使用的服务；下线流程应「先删 DNS 记录、再释放服务资源/删除应用」；仍需保留的记录在 SaaS 侧做归属验证/保留声明。
- **平台侧**：第三方服务应对自定义域名强制所有权验证（TXT/文件/HTTP），删除应用时同步保留/锁定 hostname，防止被其他租户抢注。
- **监控**：证书透明度（CT）日志监控为目标域名新签发的证书；对指向常见 SaaS 共享入口的 CNAME 做告警；定期用 takeover 检测工具（nuclei 相关模板、subjack 等）扫描；对子域内容/默认页指纹变化监控。
- **防御**：高价值子域使用独立托管/专用 IP 并设 CAA；不把重要 Cookie 设为父域 Domain 作用域；不要把宽泛子域加入 CSP/CORS/OAuth 白名单；发现接管后立即删除悬空 DNS、向 SaaS 报告回收域名、吊销异常证书并排查钓鱼。
- **检测信号**：子域解析到了不再属于组织的服务；页面出现服务默认 404/未配置页；SaaS 侧自定义域名出现非本组织账户。
