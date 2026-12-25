---
id: web-php-framework-comexe-ras4-hardcoded-admin-password
title: 科迈 RAS 4.0 安装程序硬编码管理员账户密码：RAS_admin/RASCOM 可直登并配合 RDP 进入主机
type: scenario
domain: web
path: web/php/framework
technique: comexe-ras-hardcoded-admin-credential
tags:
- php
- cms
- comexe
- hardcoded-credential
- rdp
- windows
- credential
cve: []
severity: high
confidence: high
affected_versions: 科迈 RAS 4.0（原文审计版本）
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V898
  verified_at: '2026-11-17T10:22:31+08:00'
  notes: 已对照原文与 10 张截图核对：图01 IDA SetupCfg.dll 显示 RASCOM 与明文 1A2b3c4d56.，图02 .rdata 显示 aR1a2b3c4d56 db 'R1a2b3c4d56.'（RAS_admin），账户/密码表与卡片一致；图10 FOFA title=登录&&title=科迈 837 条（卡片未写数量）。修正『密码不可更改/安装后不提示修改』为原文未说明，避免无依据断言。affected_versions 保留『科迈 RAS 4.0（原文审计版本）』：原文标题与正文明确审计版本为 RAS4.0。dedup 判 new。
url: /docs/web/php/framework/web-php-framework-comexe-ras4-hardcoded-admin-password/
draft: false
kb_aliases:
- 科迈 RAS 硬编码密码
- RAS_admin 密码
- RASCOM 账户
- SetupCfg.dll 硬编码
- Comexe RAS 4.0
---

## 一句话结论

科迈 RAS 4.0 安装时会创建两个管理员账户 `RAS_admin` 与 `RASCOM`，密码硬编码在安装程序（`SetupCfg.dll`）里（原文未说明安装后是否强制修改）：`RASCOM / 1A2b3c4d56.`、`RAS_admin / R1a2b3c4d56.`；目标若开放 RDP，可直接用这两组凭据登录 Windows 主机。

## 原理

- 安装程序 `SetupCfg.dll` 中存在对账户名与密码字符串的直接引用：IDA 中可见 `sub_10003940(..., "RASCOM", 6)` 与 `sub_10003940(..., "1A2b3c4d56.", 11)`，`.rdata` 段中 `aR1a2b3c4d56: db 'R1a2b3c4d56.',0` 为 `RAS_admin` 的密码明文。
- 两个账户都是管理员且密码以明文固定在安装程序中；攻击者只要读到安装程序或通过任意泄露点拿到字符串，就得到对所有同版本部署都可能有效的通用凭据（原文实测可登录）。
- 若目标主机同时开放 RDP（3389），凭据可直接用于交互登录；即使不开 RDP，也可能用于其它复用该口令的服务/接口。
- 原文先用 FOFA 按 `title="登录" && title="科迈"` 定位大量公网资产，再对命中资产尝试验证——说明该类硬编码凭据在大规模部署中影响面很广。

## 触发条件

- 目标为科迈 RAS 4.0（原文审计版本），安装后默认创建 `RAS_admin`/`RASCOM` 且未改密。
- 目标开放 RDP 或其它可使用这两个本地管理员账户的入口。
- 攻击者已知硬编码凭据（通过程序逆向、公开资料或本文）。

## 利用步骤

1. 从安装包定位 `SetupCfg.dll`（或任意可得的 RAS 4.0 安装介质）。
2. IDA 分析：搜索字符串或看 `sub_10001FF0`/`sub_10003940` 的引用，提取 `RAS_admin`、`RASCOM` 及其密码明文。
3. 对目标主机确认是否开放 RDP（扫描 3389），或用 FOFA 等资产测绘按产品特征批量定位。
4. 用 `RASCOM / 1A2b3c4d56.` 或 `RAS_admin / R1a2b3c4d56.` 尝试 RDP 登录，成功后获得主机管理员权限。

## PoC

硬编码凭据：

```text
RASCOM / 1A2b3c4d56.
RAS_admin / R1a2b3c4d56.
```

RDP 登录：

```text
mstsc /v:<target>:3389
# 用户名 RAS_admin 或 RASCOM，密码如上
```

程序内证据（IDA 伪代码）：

```c
sub_10003940(a1, "RASCOM", 6);
sub_10003940(a4, "1A2b3c4d56.", 11);
```

## 变体与关联

- 同产品其它入口：`Server/*.php` 多处 SQL 注入（含 INTO OUTFILE 写 webshell）见 [[web-generic-sqli-comexe-ras-server-php-outfile-webshell]]；Cookie `RAS_Admin_UserInfo_UserName=admin` 认证绕过见 [[web-generic-auth-cookie-comexe-ras-admin-cookie-auth-bypass]]。
- 通用思路：安装包/二进制中的硬编码凭据适用于同版本全量部署，是「一次逆向、全网通杀」的典型；拿到后优先尝试 RDP/SMB/产品管理接口复用。

## 检测与防御

- 检测：RDP 登录日志出现 `RAS_admin`/`RASCOM` 账户；新部署主机未修改默认管理员口令；资产测绘中存在带相应标题特征的公网 RAS 实例。
- 防御：安装后立即修改/禁用这两个内置账户；限制 RDP 暴露面（VPN/白名单）；升级厂商修复版本；对内网同类产品做凭据排查。
