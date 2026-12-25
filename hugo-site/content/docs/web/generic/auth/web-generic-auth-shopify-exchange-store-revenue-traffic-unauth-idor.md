---
id: web-generic-auth-shopify-exchange-store-revenue-traffic-unauth-idor
title: Shopify Exchange 商户数据接口未授权 IDOR：/shops/<storeName>/revenue_data.json 与 traffic_data.json 按店名枚举泄露数千家商店收入与流量
type: scenario
domain: web
path: web/generic/auth
technique: store-analytics-json-store-name-unauth-idor
tags:
- web
- idor
- unauthorized
- info-disclosure
- api
- json
- business-data
- shopify
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T21:23:28+08:00'
  notes: '已对照原文全文与 20 张图核对：图01 diff 显示两条被删路径、图02 $260,912 总营收、图04 revip.py Total of domains found: 999、图14 bash 循环 + dap 插入 store 字段写 sales_data.txt、图15/17 落盘 JSON、图19 CVSS 3.0 7.5 High、图20 HackerOne 标题 +12000 stores 均与卡片一致；curl 404 自建店对照（HTTP/2 404、nginx/1.15.9、application/json）与 200/304 筛选语义一致。修正：原理中“响应并带 store 字段”有误——原文脱敏样本无店名字段，store 字段是脚本 dap json + insert 补插的（与卡片步骤5自相矛盾），已按原文改为“响应本身不含店名、由脚本补插”，并同步 staging。affected_versions 留空正确（SaaS 第三方接口无版本声明）。dedup 除自身外 top 候选为其它 IDOR 机制卡（new），非同链。未实测请求。'
url: /docs/web/generic/auth/web-generic-auth-shopify-exchange-store-revenue-traffic-unauth-idor/
draft: false
kb_aliases:
- exchange.shopify.com IDOR
- exchangemarketplace.com 未授权
- revenue_data.json 信息泄露
- traffic_data.json 信息泄露
- 按店名枚举商户收入数据
- Shopify Exchange App 漏洞
- 商店经营数据未授权访问
---

## 一句话结论

Shopify Exchange Marketplace（`exchange.shopify.com`，别名 `exchangemarketplace.com`）的商户分析 JSON 接口 `/shops/<storeName>/revenue_data.json` 与 `/shops/<storeName>/traffic_data.json` 只凭路径中的店名（`<store>.myshopify.com` 的子域标签）定位数据，既不要求登录也不校验调用者与商店的归属关系；只要目标商店安装了 Shopify Exchange App，匿名替换 `storeName` 就能拿到该店从 2015 年至今的按月收入/流量明细（未授权访问/IDOR，按 CVSS 3.0 评为 7.5 High）。未安装该 App 的店铺返回 404，因此批量请求时用 200/304 即可筛出受影响商店，用 404 排除未安装对象，得到数千家商户的敏感经营数据。

## 原理

- **接口与对象**：`https://exchange.shopify.com/shops/<storeName>/revenue_data.json` 和 `https://exchangemarketplace.com/shops/<storeName>/traffic_data.json`。响应是 JSON 对象：key 为 `YYYY-MM-01` 月份、value 为该月数值（原文脱敏样例 `{"2018-03-01":102.81,"2018-04-01":13246.83,"2018-05-01":29865.84,...}`，响应本身不含店名）；图 15/17 里每条记录中的 `store: "<name>.myshopify.com"` 字段是原文脚本用 `dap json + insert` 自行补插后落盘的。时间序列覆盖 2015 年至当前月。
- **对象级鉴权缺失（IDOR）**：`storeName` 是客户端可控的路径参数，服务端直接按它查库返回，不校验请求方是否登录、是否有权访问该商店，也没有 session/Token 与 store 的绑定。匿名 `curl` 直接返回 200，换一个 `storeName` 即换一家商户的数据。
- **对象标识可枚举**：店名就是 Shopify 商店子域 `<store>.myshopify.com` 的第一段，公开且可批量获取（反向 IP、FDNS 被动 DNS 按共享 CNAME `shops.myshopify.com` 过滤、页面 `window.Shopify.Checkout.apiHost` 提取），所以 IDOR 的“猜 ID”门槛被消除，可横向批量枚举。
- **状态码语义（受影响范围）**：只有安装过 Shopify Exchange App 的商店才暴露数据。原文用自建新店测试得到 404（`HTTP/2 404`、`server: nginx/1.15.9`、`content-type: application/json`），说明接口本身存在但对象未安装 App；有数据的店铺返回 200/304。因此 `200/304 = 受影响`、`404 = 未安装 App`。原文称该 App 在漏洞发现前几个月才推出，“任何安装了 Exchange App 的商家都会受到这个攻击”。
- **发现线索**：攻击者长期监控 Shopify 的资产/新 URL/新 API；几个月后收到通知，diff 显示 `/shops/REDACTED/traffic_data`、`/shops/REDACTED/revenue_data` 两条路径从子域上被删除（`1,2d0`）。被删的内部 API 路径本身就是“存在未公开接口”的信号，值得回溯尚未下线的同族端点。
- **为什么成立**：数据端点把“对象标识”交给调用方路径参数，而授权只停留在“能否访问该服务”的层面，缺少对象级（store × requester）权限校验，且返回体直接是完整明细 JSON，无脱敏或聚合。
- **影响**：泄露商户月收入、总营收、流量走势、店铺域名等商业机密；无需任何权限、用户交互或前置知识（除店名外），CVSS 3.0 向量约为 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = 7.5 High。原文报告最终确认影响“+12000 家 Shopify 商店的销售与流量数据”，并展示了单店总营收（示例 $260,912）与月度收入曲线。

## 触发条件

- 目标 SaaS 平台存在按租户/商店 slug 索引的 JSON 数据接口，如 `/shops/<storeName>/revenue_data.json`、`/traffic_data.json`。
- 目标对象（商店）已安装对应的第三方应用（Shopify Exchange App），否则返回 404。
- 接口未做认证或未做对象级授权：匿名请求可返回 200，或仅凭可枚举的公开店名即可访问。
- 攻击者能获得/枚举 `storeName` 名单（反向 IP、被动 DNS FDNS 过滤、页面 `apiHost` 提取等，见关联卡）。
- 网络可达（原文遇到 WAF 限速时用低速串行请求绕过，属操作性步骤而非漏洞成立条件）。

## 利用步骤

1. 确认端点与 JSON 响应：`curl -s "https://exchange.shopify.com/shops/<storeName>/revenue_data.json"`，并用别名域 `exchangemarketplace.com` 和 `/traffic_data.json` 交叉验证。
2. 用自建或已知未安装 App 的店铺请求：`curl -I "https://exchangemarketplace.com/shops/<newStore>/revenue_data.json"` 得到 404，确认接口存在但依赖 App 安装；再用已知已安装 App 的店铺确认 200 与数据内容。
3. 准备 `storeName` 名单：小规模用反向 IP 反查 `shops.myshopify.com`（约 999 个域名）；大规模用 FDNS 被动 DNS 按 CNAME 目标过滤得到 80 万+ 商店名（见关联 recon 卡）。
4. 批量请求 `/shops/<storeName>/revenue_data.json`：200/304 记为受影响店铺并保存 JSON；404 跳过；遇到 403/`Not permitted` 说明触发 WAF 限速，降低请求速率后继续。
5. 在每条响应里补回 `store=<name>.myshopify.com` 字段后落盘（原文用 `dap json + insert store=$i.myshopify.com + json` 再 `jq -c` 写入 `sales_data.txt`），便于按店铺汇总。
6. 汇总分析：按店铺绘制月收入/流量曲线、计算总营收（原文示例 $260,912）、统计受影响商店数量。
7. 报告：以匿名可复现的请求、自有店铺对照与数据差异为证据，按 CVSS 3.0 评估 7.5 High。

## PoC

```bash
# 1) 单店匿名验证：替换 storeName
curl -s "https://exchange.shopify.com/shops/${storeName}/revenue_data.json"
curl -s "https://exchangemarketplace.com/shops/${storeName}/traffic_data.json"

# 2) 未安装 App 的自有店铺（对照：接口存在但 404）
curl -I "https://exchangemarketplace.com/shops/${newStore}/revenue_data.json"
# HTTP/2 404
# server: nginx/1.15.9
# content-type: application/json
```

响应样例（原文脱敏）：

```json
{"2018-03-01":102.81,"2018-04-01":13246.83,"2018-05-01":29865.84,"2018-06-01":45482.13,"2018-07-01":39927.62,"2018-08-01":25864.51,"2018-09-01":14072.72,"2018-10-01":2072.16,"2018-11-01":13544.78,"2018-12-01":26824.54,"2019-01-01":31570.89,"2019-02-01":18336.71}
```

批量枚举骨架（原文用单线程 bash + curl 降低请求速率以避开 WAF；`dap` 用于把店名插入 JSON）：

```bash
#!/bin/bash
# stores-exchange.txt: 每行一个 storeName（见关联 recon 卡）
for i in $(cat stores-exchange.txt); do
  j=$(curl -s "https://exchangemarketplace.com/shops/$i/revenue_data.json" \
      | dap json + insert store="$i.myshopify.com" + json)
  echo "$j" | jq -c . >> sales_data.txt
done
```

## 变体与关联

- **租户名枚举**：[[pentest-recon-saas-tenant-subdomain-shared-cname-fdns-enum]]（反向 IP / FDNS 按共享 CNAME `shops.myshopify.com` 过滤 / `window.Shopify.Checkout.apiHost` 页面提取，为本卡的批量利用提供 storeName 名单）。
- **限速绕过**：[[pentest-recon-low-rate-directory-scan-cc-bypass]]（低速单线程枚举避开 WAF 频率阈值；本卡原文的批量脚本同理）。
- **同类对象级授权缺失**：[[web-generic-auth-endpoint-granularity-unauth-list-bulk-pii]]（单条 queryById 校验、list 未鉴权批量拉 PII）、[[web-generic-auth-idor-chinese-codepoint-digit-id-enumeration]]、[[web-generic-auth-unauth-update-password-by-id-oldpwd-missing]]、[[web-generic-auth-education-exam-studentid-dto-idor]]。
- **变体方向**：其它按可枚举 slug（店铺名、租户名、子域标签、用户名）索引的 SaaS 数据接口，如 `/shops/<slug>/orders.json`、`analytics`、`export`；用“自己注册一个对象 → 404/空数据”与“换别人 slug → 200 有数据”的对照确认。
- **状态码 oracle**：404 与 200 的差异不仅可筛受影响对象，也泄露了“某店是否安装了某 App”，可进一步绘制平台插件装机面。
- **关联资产监控**：原文通过长期监控新 URL/API 的 diff 发现被删的 `/shops/.../revenue_data` 路径；资产变更通知中的新增/删除路径常指向未公开接口（[[pentest-recon-scheduled-subdomain-monitor-new-asset-diff]] 的同类思路）。
- **边界**：接口只暴露安装 App 的店铺；未安装者为 404，不能据此判定“无此漏洞”。若接口后续加登录态或签名校验，则转为需要凭据的越权/IDOR 变体。

## 检测与防御

- **对象级授权**：按租户/商店索引的数据接口必须从服务端会话/Token 解析出调用者身份，再与路径 `storeName` 做归属校验（或仅允许读取与自身绑定的商店），匿名请求直接返回 401/403；不要用客户端传来的 store 标识决定读谁的数据。
- **第三方应用最小权限**：应用市场类 App 安装后暴露的数据接口要单独鉴权、带签名/短时效 token 与 OAuth scope，只返回商家授权范围内的字段；对商家敏感经营数据默认不开放原始时间序列。
- **消除可枚举 ID 与状态 oracle**：不要用公开可枚举的店名作为无认证对象 ID；对无权限/不存在的对象返回统一响应，避免 404/200 差异泄露 App 安装状态。
- **检测**：监控对 `/shops/*/revenue_data.json`、`/traffic_data.json` 的批量遍历（同一 IP 连续换 storeName、404/200 混合、请求速率均匀偏低）；对 API 访问日志做异常枚举检测与告警。
- **缓解**：WAF 频率限制/单 IP 限速只能延缓批量枚举（攻击者降低速率即可绕过），必须与授权修复配合；对高价值数据接口增加审计日志与出站数据量告警。
