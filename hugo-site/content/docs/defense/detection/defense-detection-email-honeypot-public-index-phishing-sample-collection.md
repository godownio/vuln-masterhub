---
id: defense-detection-email-honeypot-public-index-phishing-sample-collection
title: 蜜罐邮箱收集钓鱼样本：创建专用蜜罐邮箱并在外部站点公开使其被搜索引擎收录，提升接收钓鱼邮件的概率，按邮件内容响应并把二进制附件送在线沙箱分析
type: scenario
domain: defense
path: defense/detection
technique: email-honeypot-public-index-phishing-samples
tags:
- defense
- detection
- email
- honeypot
- phishing
- threat-intelligence
cve: []
severity: low
confidence: low
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1482
  verified_at: '2026-12-21T17:13:59+08:00'
  notes: 已对照原文核对：原文做法为创建蜜罐邮箱、在多个外部站点发布地址使其被搜索引擎收录以提高收到钓鱼邮件几率、据邮件内容响应、二进制附件送在线沙箱或威胁情报平台分析，卡内均已匿名化为通用表述，未出现厂商或产品名；威胁情报提取与网关联动封禁为延伸说明，PoC 已注明原文无脚本；dedup 复核 related 为退信头指纹侦察卡，非同链；domain 与 path 首段一致、cve 为 []、无 sources 字段、无赛事名；原文无受影响版本，affected_versions 留空正确。未验证点：该做法为原文经验性建议，未实际做邮箱收录与样本回收验证。
url: /docs/defense/detection/defense-detection-email-honeypot-public-index-phishing-sample-collection/
draft: false
kb_aliases:
- 蜜罐邮箱
- email honeypot
- 钓鱼邮件样本收集
- 蜜罐邮箱 搜索引擎收录
- 钓鱼邮件 沙箱分析
---

## 一句话结论

专门建一个不作业务用途的「蜜罐邮箱」，在多个外部站点主动发布这个地址让它被搜索引擎收录：钓鱼投递方从公开渠道采集邮箱时会把钓鱼邮件发进来，企业因此能提前拿到钓鱼样本、按内容做响应，并把收到的二进制附件交给在线沙箱分析。

## 原理

- 钓鱼邮件发送者通常从公开网页、论坛与被爬取的地址库采集收件地址；主动在外部站点点缀并让搜索引擎收录该邮箱，等于给采集者下饵，原文称可「增加邮箱收到钓鱼邮件的几率」。
- 该邮箱不承载真实业务，收到的钓鱼/垃圾邮件占比高、正常邮件噪声少，便于筛选样本。
- 拿到的邮件可提取发件人、主题、链接、附件哈希等作为威胁情报，用于内部预警、邮件网关封禁与规则补充。
- 收到的二进制附件送到在线沙箱/威胁情报平台跑一遍（原文做法），可快速判断是否为恶意载荷，再决定应急响应动作。
- 边界：只覆盖「投递到该邮箱」的样本；只发给真实员工的定向钓鱼仍需邮件网关与团队上报发现。

## 触发条件

- 企业邮箱或邮件网关支持新建独立邮箱账号，且该账号不作为任何真实业务联系地址。
- 能在可被搜索引擎收录的外部站点发布该地址。
- 具备在线沙箱/威胁情报平台或隔离环境用于附件分析，以及邮件网关联动封禁能力。

## 部署步骤

1. 创建一个与公司域名相关的蜜罐邮箱账号，标记为非业务用途，并在邮件网关侧单独归类。
2. 在多个外部站点/公开页面发布该邮箱地址，等待搜索引擎收录。
3. 定期巡检蜜罐邮箱收件，提取发件人、URL、附件哈希等 IOC。
4. 对二进制附件用在线沙箱/威胁情报平台分析；确认恶意后同步给邮件网关封禁并做内部通报。

## PoC

无 PoC（原文仅给出这一做法，未给具体脚本或配置）。

## 变体与关联

- 组织内其它蜜罐形式：公网蜜罐甜度/引流、端口蜜罐等，参见 [[defense-detection-honeypot-salience-traffic-diversion]]。
- 邮件侧取证：发件头伪造检测见 [[defense-forensics-email-header-spoof-detection]]。

## 检测与防御

- 检测：把蜜罐邮箱收到的发件域、URL、附件哈希加入邮件网关黑名单与 SIEM 告警；若同源发件人开始投递真实员工，立即升级处置。
- 防御：邮件网关开启 SPF/DKIM/DMARC 与附件沙箱检测；开展全员钓鱼意识培训；清理公网上暴露的真实员工邮箱。
