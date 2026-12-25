---
id: iot-dlink-dwr932b-appmgr-default-admin-credential-chpasswd
title: D-Link DWR-932B 未配置状态由 appmgr 自动创建默认管理员 admin/admin（uid 168，/bin/sh）
type: scenario
domain: iot
path: iot
technique: dlink-dwr932b-default-admin-chpasswd-credential
tags:
- iot
- router
- dlink
- default-credentials
- firmware
- chpasswd
- authentication-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1044
  verified_at: '2026-12-10T14:43:33+08:00'
  notes: 已对照原文与图13核对；chpasswd创建admin/admin与uid168逻辑一致；静态逆向证据，未动态验证登录
url: /docs/iot/iot-dlink-dwr932b-appmgr-default-admin-credential-chpasswd/
draft: false
kb_aliases:
- DWR-932B 默认口令
- admin/admin 默认管理员
- mod_sysadm_config_passwd
- chpasswd 默认账户
---

## 一句话结论

D-Link DWR-932B 的 `/bin/appmgr` 在"管理员尚未配置"的判定分支里，用 `chpasswd` 把管理员账户固定创建为 `admin`/`admin`（uid 168、shell `/bin/sh`）；处于出厂/未初始化状态的设备，攻击者用 admin/admin 即可登录设备管理面（Web 或控制台 shell），无需任何漏洞。

## 原理

- **首启初始化逻辑写死口令**：反编译函数 `mod_sysadm_config_passwd()` 先检查 `mod_sysadm_config_done()`，未完成配置时执行：
  - `echo "admin:x:168:168::/bin/sh" >> /etc/passwd`（创建 uid=gid=168、shell 为 `/bin/sh` 的账户）；
  - `echo "admin:x:168:" >> /etc/group`；
  - `echo "admin:admin" > /tmp/tmpw` 后 `chpasswd < /tmp/tmpw` 设置密码，最后删除临时文件。
- **为什么成立**：厂商为了让设备在首次上电、用户尚未设置管理员时仍能进入管理界面，把账户名与口令同时硬编码；校验只依赖"是否已完成配置"这一状态位，不区分来源。任何能触到管理入口的人在设备初始化窗口内都能用固定口令通过认证。
- **权限影响**：该账户 uid 168、shell `/bin/sh`，一旦通过 Web 登录成功，cookie/session 就是管理员权限；若设备把该账户同时用于 telnet/控制台（部分固件版本如此），则直接得到 shell。
- **边界**：设备一旦完成管理员配置，默认账户可能被改口令或禁用；利用窗口是"出厂/恢复出厂后、用户未配置前"。原文只做静态逆向，未在真实设备上验证登录流程。

## 触发条件

- 目标 DWR-932B 处于出厂默认或恢复出厂后的未配置状态（`mod_sysadm_config_done` 未置位）。
- 攻击者可达设备 Web 管理端口，或设备开放 telnet/控制台登录。
- 用户尚未修改默认管理员口令（或设备逻辑未强制改密）。

## 利用步骤

1. 扫描/发现设备管理入口（80/443 或 telnet 23）。
2. 在登录页使用 `admin`/`admin` 尝试登录；未配置设备会接受并进入管理界面。
3. 登录后检查权限：修改 Wi-Fi、端口映射、固件升级、命令执行类功能（如诊断 ping）即可进一步拿到 shell。
4. 若设备把该账户暴露在 telnet/控制台，直接用 `admin:admin` 登录得到 `/bin/sh`。
5. 授权测试中记录登录前后截图；测试后恢复设备配置。

## PoC

原文为反编译证据，无独立 PoC。核心逻辑（反编译示意）：

```c
int mod_sysadm_config_passwd() {
    char s[88];
    if (mod_sysadm_config_done())
        return 0;
    sprintf(s, "echo \"%s:%d:%d::/bin/sh\" >> %s", "admin", 168, 168, "/etc/passwd");
    system(s);
    sprintf(s, "echo \"%s:x:%d:\" >> %s", "admin", 168, "/etc/group");
    system(s);
    sprintf(s, "echo \"%s:%s\" > /tmp/tmpw", "admin", "admin");
    system(s);
    system("chpasswd < /tmp/tmpw");
    system("rm -f /tmp/tmpw");
    return 1;
}
```

登录尝试（浏览器或 curl）：

```bash
curl -i -u admin:admin http://<target>/    # 若为 Basic 认证
# 或浏览器打开管理页，输入 admin / admin
```

## 变体与关联

- 与 [[iot-netcore-igdmtpd-udp-53413-netcore-popen-backdoor]] 中"硬编码用户名即认证通过"不同：本卡是标准用户名+固定密码的默认凭证，依赖设备未配置状态。
- 与固件中硬编码的 Wi-Fi PSK（SSID QSoftAP / 1234567890）构成同一设备的两层默认凭证：先接入无线，再以 admin/admin 进管理面。
- 变体：同类"首次启动创建默认管理员"逻辑常见于运营商定制固件与 OEM 方案；审计时搜索 `chpasswd`、`/etc/passwd` 写入与固定字符串 `admin`。

## 检测与防御

- 检测：固件中存在向 `/etc/passwd` 写入 uid 168 账户并 `chpasswd` 的逻辑；设备交付后 `/etc/passwd` 出现非用户创建的 admin 账户；登录日志中 admin 从异常来源登录。
- 防御：出厂流程强制首次登录改密；设备初始化完成前限制管理面仅本地可达；部署时检查并删除默认账户；对管理面做网络隔离与强口令策略。
