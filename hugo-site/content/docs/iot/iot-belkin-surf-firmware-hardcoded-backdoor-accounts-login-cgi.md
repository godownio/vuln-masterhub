---
id: iot-belkin-surf-firmware-hardcoded-backdoor-accounts-login-cgi
title: Belkin SURF 固件隐藏后门账户（engineer/wlan_config/wlan_power）：向 /cgi-bin/login.exe 提交 pws 参数即把来源 IP 标记为已登录
type: scenario
domain: iot
path: iot
technique: firmware-hardcoded-backdoor-account-login-mark
tags:
- iot
- router
- belkin
- firmware
- backdoor
- hardcoded-credential
- auth-bypass
- reverse-engineering
cve: []
affected_versions: Belkin N150 (F9K1001)、Belkin N300 (F9K1002)；验证于 Belkin N300 (F7D2301v1)
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1290
  verified_at: '2026-12-15T05:38:37+08:00'
  notes: 已对照原文及 12 张截图逐张核对：三后门账户 engineer/wlan_config/wlan_power、POST /cgi-bin/login.exe 的 pws 参数、反汇编密码比较与 Location 状态页、来源 IP 标记已登录均一致；未独立复现；dedup 无同链候选，dup-scan 无涉及 pair。
url: /docs/iot/iot-belkin-surf-firmware-hardcoded-backdoor-accounts-login-cgi/
draft: false
kb_aliases:
- Belkin 后门账户
- engineer wlan_config wlan_power
- login.exe 后门密码
- Belkin SURF 认证绕过
- 固件隐藏账户
---

## 一句话结论

Belkin SURF 路由器固件内置三个未暴露在 Web 界面、用户无法删除的硬编码后门账户 `engineer`、`wlan_config`、`wlan_power`；攻击者只需向 `/cgi-bin/login.exe` 提交 `pws=<其中一个值>`，设备即把该来源 IP 标记为“已登录”，随后可免凭据访问特权页面。

## 原理

固件登录 CGI（`/cgi-bin/login.exe`）中存在针对硬编码字符串的后门分支：反汇编里可看到把提交的密码与 `engineer`、`wlan_config`、`wlan_power` 逐个比较，任一匹配就输出 `Login success` 并把会话状态绑定到来源 IP（响应 Location 指向对应特权页面，如 `/engineer_status.htm`、`/wlan_config_status.htm`、`/wlan_power_status.htm` 一类状态页）。

- 这些账户不在 Web 登录界面出现，最终用户无法修改或删除；
- 鉴权模型粗糙：登录成功的标记只与来源 IP 关联，提交一次正确的 `pws` 即完成“登录”，无需用户名；
- 后门权限直接打开管理面，可衔接该固件的其他认证后漏洞（如 `upgrade.exe` 的缓冲区溢出）。

## 触发条件

- 目标为 Belkin SURF 系列路由器（Belkin SuperTask! RTOS 固件，原文验证 Belkin N300 F7D2301v1，同类研究覆盖 N150 F9K1001 / N300 F9K1002）；
- 攻击者能访问设备的 Web 管理接口 `/cgi-bin/login.exe`（LAN 侧，未认证）；
- 设备未针对后门账户做修补（该产品已停产，厂商不再修补）。

## 利用步骤

1. 向 `/cgi-bin/login.exe` 发送表单 POST，`pws` 填三个后门值之一（`engineer`、`wlan_config`、`wlan_power`），可带 `totalMSec` 时间戳参数。
2. 响应返回登录成功并给出 Location 跳转（对应特权状态页）。
3. 此时该来源 IP 被标记为已登录，直接访问需要认证的特权页面（系统配置、固件升级等）。
4. 可继续利用认证后漏洞（例如 `upgrade.exe` 的 multipart boundary 缓冲区溢出）进一步提权/执行代码。

## PoC

```http
POST /cgi-bin/login.exe HTTP/1.1
Host: 192.168.2.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 40

pws=wlan_config&totalMSec=1550679614.642
```

`pws` 依次替换为 `engineer`、`wlan_power` 亦可。

## 变体与关联

- 变体：三个后门值（engineer / wlan_config / wlan_power）对应不同用途的特权页面，均通过同一个 login.exe 后门分支。
- 关联卡片：[[iot-belkin-surf-upnp-addportmapping-newremotehost-strcpy-stack-overflow]]（同固件 UPnP 栈溢出）；[[iot-dlink-dwr932b-appmgr-default-admin-credential-chpasswd]]（其他路由器固件默认/硬编码账户类场景）。
- 该后门可视为认证后漏洞（升级 CGI 溢出）的前置跳板。

## 检测与防御

- 检测：Web 日志中出现对 `/cgi-bin/login.exe` 的 POST 且 body 含 `pws=engineer`、`pws=wlan_config`、`pws=wlan_power`；或请求未带合法用户名却返回登录成功/领取特权 Session。
- 缓解：固件移除硬编码后门分支，登录必须以完整凭据校验并绑定服务器端会话令牌（而非来源 IP）；该产品无补丁，建议停用或更换为仍受支持的路由器。
