---
id: web-generic-file-upload-date-md5-filename-size-path-prediction
title: 上传成功不回显路径：按源码注释泄露的「日期_md5(文件名+字节数)前10位」规则本地计算出 WebShell URL
type: scenario
domain: web
path: web/generic/file-upload
technique: upload-path-prediction-md5-filename-size
tags:
- file-upload
- webshell
- path-prediction
- filename
- md5
- info-leak
- php
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1032
  verified_at: '2026-12-10T07:50:53+08:00'
  notes: 已对照原文与图27/30/31/33/34/36核对：响应源码注释为 上传路径格式：日期_MD5(文件名+大小的前10位).扩展名（图27）；图30 示例 222.php/35 字节 md5=029b4bbbad3749bd80ecd045e44404ed 取前10位得 20250328_029b4bbbad.php，与卡一致；图33 md5 计算器输入 cs.php61 得 1ce6942aefe345e29d85ff2c90f30b64，图34 访问 /uploads/20250330_1ce6942aef.php 输出 2025-03-30 07:03:31，图36 第二次上传为 20250330_aa50fe0d95.php，均与卡一致。核对时已修正卡内 md5 全串笔误（原漏一个 e，为 1ce6942aef345e29d85ff2c90f30b64，前10位 1ce6942aef 不变），三处已改为 1ce6942aefe345e29d85ff2c90f30b64。dedup 除自匹配外仅 related（blind-timestamp-filename-bruteforce 为时间戳爆破，本卡为确定性 md5 派生+注释泄露，非同链）。原文未标组件版本，affected_versions 未设置正确。未验证点：未实测目标。无 sources/source_url。
url: /docs/web/generic/file-upload/web-generic-file-upload-date-md5-filename-size-path-prediction/
draft: false
kb_aliases:
- 上传路径预测
- md5(文件名+大小) 前10位
- 日期_md5 命名规则
- 上传不返回路径定位
- 注释泄露上传命名规则
- 上传落地路径计算
---

## 一句话结论

上传接口只提示"文件上传成功"、不回显 URL，但响应页面源码里残留开发注释"上传路径格式：日期_MD5(文件名+大小的前10位).扩展名"，且保存算法实际是 `date('Ymd') . '_' . substr(md5(文件名 . 文件字节数), 0, 10) . '.' . 扩展名`；攻击者用自己可控的文件名与本地数出的字节数离线算出 md5 前 10 位，即可拼出 `/uploads/20250330_<md5前10位>.php` 直接访问执行。

## 原理

- 服务端重命名完全由**攻击者可控输入（文件名）**与**可观测输入（上传文件的精确字节数）**派生，没有随机盐、时间随机量或服务端秘密参与；同一输入永远得到同一输出，因此路径可离线复算。
- "不回显路径"只是少给了一个响应字段，不构成安全性：命名算法一旦泄露（本例为上传页 HTML 源码里的注释），路径就从"未知"变成"可计算"。
- 注释本身写得有歧义："文件名+大小的前10位"容易被读成"文件名 + 大小的前 10 位"；原文用示例（`222.php`、35 字节）与 md5 计算器逐位验证，实际算法是**先拼接"文件名+字节数"再 md5、最后取密文前 10 位**，即 `20250328_029b4bbbad.php`；同名文件 61 字节时 `md5("cs.php61") = 1ce6942aefe345e29d85ff2c90f30b64`，落地为 `20250330_1ce6942aef.php`。
- 目录通常在注释/页面结构里也能确认（本例为 `/uploads/`）；日期取服务器当天 `Ymd`，可用响应 `Date` 头或临近时间估算。

## 触发条件

- 上传接口成功但不返回文件 URL/路径（响应只有"文件上传成功"之类提示）；
- 保存文件名由确定性规则派生：`日期 + md5(文件名+大小) 截断`、`时间戳`（可爆破，见关联卡）、`md5(内容)` 等，且攻击者能获得或推断规则；
- 命名规则出现在页面注释、JS、错误信息或源码中（信息泄露作为辅助）；
- 上传目录 Web 可访问且解析脚本。

## 利用步骤

1. 上传载荷（如 `<script language="php">...</script>` 的 .php 文件），记录本地文件的**精确字节数**（本例 61 字节）和提交的文件名（`cs.php`）。
2. 查看上传响应 HTML 源码，发现注释"上传路径格式：日期_MD5(文件名+大小的前10位).扩展名"。
3. 用示例理解歧义后确认算法：`md5("cs.php61") = 1ce6942aefe345e29d85ff2c90f30b64`，取前 10 位 `1ce6942aef`。
4. 按 `日期_md5前10位.扩展名` 拼接：`/uploads/20250330_1ce6942aef.php`，浏览器访问，页面输出 `date()` 结果，确认 WebShell 可执行。
5. 换成一句话/Godzilla 载荷重新上传，按同一规则算出新路径（原文第二次上传得到 `20250330_aa50fe0d95.php`），连接管理。

## PoC

```bash
# 文件名 cs.php，文件字节数 61，上传日期 2025-03-30
printf '%s' 'cs.php61' | md5sum
# 1ce6942aefe345e29d85ff2c90f30b64

# 取前 10 位，拼日期与扩展名
# URL: /uploads/20250330_1ce6942aef.php
curl http://target/uploads/20250330_1ce6942aef.php
# 回显 date('Y-m-d h:m:s') 的时间，说明 WebShell 已落地执行
```

## 变体与关联

- 关联"无回显上传按时间戳命名爆破落地文件名"卡：那条链用 Intruder 爆时间位/序号位；本卡是确定性 md5 派生 + 规则泄露，本地一次算准，无需爆破。
- 变体：`md5(文件内容)`、`md5(文件名)`、`日期+随机6位`（需爆破）、上传后路径存数据库且存在 SQL 注入可读（见关联卡）。
- 防御上二者同源：只要命名含服务端随机量（`random_bytes`/UUID）并对上传目录禁执行，路径不可预测即可阻断连接。

## 检测与防御

- 防御：服务端用密码学随机的文件名重命名，不向客户端暴露任何命名算法；上传目录禁止脚本执行、加访问控制；源码/注释中不出现存储路径与算法说明。
- 检测：上传接口响应中无路径但随后短时间内出现对 `/uploads/` 下规律命名（日期+10 位十六进制）文件的访问，属于典型路径预测探测。
