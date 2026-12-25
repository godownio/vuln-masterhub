---
id: iot-dlink-dir830l-web-access-ccp-setfolder-mkdir-path-traversal
title: D-Link DIR-830L /web_access.ccp setfolder 路径穿越：path/folder 未过滤 ./ 直接拼进 /var/tmp/usb 后 mkdir，可在任意可写路径建目录（如 /www）
type: scenario
domain: iot
path: iot
technique: dlink-dir830l-web-access-setfolder-mkdir-traversal
tags:
- iot
- dlink
- router
- firmware
- path-traversal
- ncc2
- mips
- authenticated
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1088
  verified_at: '2026-12-12T20:55:11+08:00'
  notes: 已对照原文与28图核对：sub_4B188C 取 folder/path，sprintf %s/%s/%s /var/tmp/usb 后 fprintf(console) 与 _system mkdir 双引号执行；未过滤 ./，path=../../../www 可建目录。影响边界为任意目录创建原语（原文未演示内容写入），已如实写入卡片边界段；severity low 与置信度合理。
url: /docs/iot/iot-dlink-dir830l-web-access-ccp-setfolder-mkdir-path-traversal/
draft: false
kb_aliases:
- web_access.ccp 路径穿越
- ccp_act=setfolder
- ncc2 web_access 目录创建
- DIR830LA1_FW100B07 路径穿越
---

## 一句话结论

D-Link DIR-830L 登录后向 `/web_access.ccp` 提交 `ccp_act=setfolder`，`ncc2` 的 `callback_ccp_web_access` 会把 `path` 与 `folder` 参数用 `sprintf("%s/%s/%s", "/var/tmp/usb", path, folder)` 直接拼接后交给 `mkdir`（先写 `/dev/console` 日志，再 `_system("mkdir \"%s\"")`）；过滤只挡了部分字符而没有挡 `.` 和 `/`，`path=../../../www` 即可在 web 根目录等任意可写路径创建以 `folder` 命名的目录，为后续落地/持久化提供路径原语。

## 原理

- **入口**：`/web_access.ccp` 由 ncc2 处理，`callback_ccp_web_access` 在 `ccp_act=setfolder` 时调用 `sub_4B188C`。
- **拼接**：函数从请求取 `folder` 与 `path` 两个参数，`sprintf(v25, 0x200, "%s/%s/%s", "/var/tmp/usb", path, folder)` 生成目标路径，没有做规范化和前缀校验。
- **执行**：随后 `fprintf(console, "mkdir \"%s\"", v25)` 打日志，并调用 `_system("mkdir \"%s\"", v25)` 真正创建目录。
- **为什么能穿越**：过滤逻辑没有拦截 `.` 与 `/`，`path=../../../www` 使 `/var/tmp/usb/../../../www` 归一化为 `/www`，`folder` 成为目录名；因此攻击者可在任意可写路径（如 web 根 `/www`）创建目录。
- **影响边界**：原文只演示了目录创建，未演示向该目录写入文件内容；单独看是任意目录创建原语，价值在于为其它写入点/持久化链提供可控路径。目标路径最终进入 `_system` 的双引号 `mkdir` 命令，若引号等字符未被过滤理论上还可进一步影响命令解析，但原文未验证，仅作审查提示。

## 触发条件

- 目标为使用 ncc2 的 D-Link 固件（原文 DIR-830L，固件 DIR830LA1_FW100B07）。
- 需要已登录会话（原文环境默认 Admin / 空密码）。
- 目标路径对运行 ncc2 的用户可写；`folder` 与 `path` 中不出现被过滤的字符（`.`、`/` 可用）。

## 利用步骤

1. 登录设备取得 Cookie（默认 admin/空密码即可）。
2. 向 `/web_access.ccp` 发送 POST：`ccp_act=setfolder&tok=ip_addr=&folder=<目录名>&path=../../../www`。
3. 服务端在 `/www/<目录名>` 创建目录；可替换 `path` 指向其它可写路径（如 `/tmp`、U 盘挂载目录）。
4. 结合其它可写文件的漏洞或管理功能，把内容放入该目录/利用目录存在性做后续利用。

## PoC

```http
POST /web_access.ccp HTTP/1.1
Host: 192.168.0.1
Content-Type: application/x-www-form-urlencoded
Cookie: uid=32sLwqx3Oz

ccp_act=setfolder&tok=ip_addr=&folder=poc4.html&path=../../../www
```

发送后设备在 `/www/poc4.html` 创建同名目录（原文以此证明穿越；无响应回显，效果需登录设备或在文件服务上观察）。仅限授权环境使用。

## 变体与关联

- 变体：`path` 可指向 `/tmp`、`/var`、U 盘挂载点等任意可写目录；`folder` 可用 `..` 继续向上影响层级。
- 关联：同一 ncc2 的 `_system` 拼接风格见 [[iot-dlink-dir820l-ping-ccp-ping-addr-command-injection]] 与 [[iot-dlink-dir830l-mydlink-api-ccp-api-page-command-injection]]（本入口把用户路径放进 `mkdir` 的双引号内，过滤面更小）。
- 边界：仅目录创建、不含内容写入，单独危害有限；是否可升级为命令注入取决于过滤是否拦截引号/反引号/换行，原文未验证。

## 检测与防御

- 检测：`/web_access.ccp` 的 `setfolder` 请求中 `path`/`folder` 含 `../`、绝对路径；设备上出现以 web 根为父目录的异常目录。
- 防御：升级厂商固件；管理面限制内网访问并改默认口令；代码层对路径做 `realpath` 归一化并校验必须位于预期根目录内，禁止把用户路径拼进 `system` 命令。
