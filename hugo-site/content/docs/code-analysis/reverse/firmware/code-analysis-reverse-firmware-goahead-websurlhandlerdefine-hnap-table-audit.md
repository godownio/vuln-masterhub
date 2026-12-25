---
id: code-analysis-reverse-firmware-goahead-websurlhandlerdefine-hnap-table-audit
title: 路由器 goahead 固件 Web 漏洞挖掘流程：binwalk 拆包 → rcS 找服务 → QEMU 模拟 → 字符串交叉引用 websUrlHandlerDefine 定位自定义 handler 与 HNAP 函数表
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: goahead-websurlhandlerdefine-hnap-function-table-audit
tags:
- iot
- firmware
- goahead
- router
- reversing
- ida
- xref
- emulation
- qemu
- hnap
- attack-surface
- methodology
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1423
  verified_at: '2026-12-20T12:38:47+08:00'
  notes: 已对照原文全文与18张图核对：img01 binwalk -Me 输出（LZMA+Squashfs 4.0 xz、Linux kernel 3.10.9）、img02 rcS 第128行 goahead &（125行 watchdog）、img03/04 fat.py（attify FAT v0.2，mipsel，br0 192.168.0.1/br1 192.168.100.1）、img05 Wizard.html、img06 web_mtn 及 cgi-bin 等目录、img12 注册点 0x42424C 的 websUrlHandlerDefine（/HNAP1→handle_HNAP1、/goform、/cgi-bin、/EXCU_SHELL→exec_shell）、img14 handle_HNAP1 从 wp+0x524 取函数名查表、img15 函数表 0x058C560、img16 snprintf echo 到 /var/hnaplog + system 均一致；已修正卡内误写的 /EXCU_SHELL→0x420000 为 →exec_shell（0x420000 只是 lui 高半基址，非函数地址），并同步 staging 草稿。未验证点：未实际解包/模拟固件；img03 与 img04 内容重复（nmap 输出未单独截图，据原文「只开了 http 和 dns 服务」）。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-goahead-websurlhandlerdefine-hnap-table-audit/
draft: false
kb_aliases:
- goahead 自定义 handler 审计
- websUrlHandlerDefine 交叉引用
- HNAP 函数表 0x058C560
- 路由器固件漏洞挖掘流程
- fat.py 固件模拟
- /HNAP1 handler 定位
- 去符号 goahead 分析
---

## 一句话结论

拿到路由器固件后按固定套路缩小攻击面：`binwalk -Me` 解包 squashfs → 读 `etc/init.d/rcS` 确认 Web 服务（goahead）→ 用 Firmware Analysis Toolkit（fat.py）/QEMU 跑起来并 nmap 找端口 → 在无符号的 goahead 里用 `/HNAP1`、`/goform`、`/cgi-bin`、`/EXCU_SHELL` 等源码字符串交叉引用 `websUrlHandlerDefine` 注册表，拿到全部自定义 URL handler → 再沿 handler 分析参数解析、全局函数表（名称串 + 函数指针）与敏感动作，逐项挖未授权/命令注入。

## 原理

- **去符号也能找入口**：goahead 被 strip 后没有符号名，但 `websUrlHandlerDefine(T("/goform"), NULL, 0, websFormHandler, 0)`、`websUrlHandlerDefine(T("/cgi-bin"), NULL, 0, websCgiHandler, 0)` 这类注册调用里的 URL 前缀字符串以 rodata 存在；从字符串做交叉引用即可到达注册点（一个函数里连续注册多个 handler），读出每个前缀对应的 handler 地址。
- **自定义 handler 是重点**：goahead 默认 handler 之外，厂商自定义 URL（如 `/HNAP1`、`/EXCU_SHELL`）由自定义函数处理，处理逻辑里常有直接拼 shell/未鉴权操作，是漏洞高发区。
- **HNAP 分发结构**：`handle_HNAP1` 从 `wp` 结构体（`wp+0x524`）取 HNAP 函数名，遍历全局函数表（每项 4 字节函数名字符串指针 + 4 字节函数指针）匹配后调用；函数表可直接 dump 出全部 RPC 动作名，逐个审计鉴权与 sink（日志、配置写入等）。
- **为什么需要模拟运行**：固件是 mipsel 的，IDA 静态看逻辑之外，用 QEMU 全系统模拟（fat.py 自动处理镜像/网络）后用 Burp 抓登录包（如 HNAP1 的 SOAPAction/HNAP_AUTH/私有 Cookie）并在运行时验证漏洞。

## 触发条件

- 有一份可解包的路由器固件（squashfs 等），Web 服务为 goahead（或类似按前缀注册 handler 的嵌入式 httpd）。
- 具备 QEMU/Firmware Analysis Toolkit（或 chroot qemu-user）仿真条件（能跑起固件或能静态分析）。

## 利用步骤

1. 解包：`binwalk -Me <firmware>.bin`，确认 squashfs、内核版本（如 Linux 3.10.9，mipsel）与目录结构；`ls squashfs-root` 看到 `web_mtn` 等 Web 目录。
2. 看启动脚本：`squashfs-root/etc/init.d/rcS`，确认末尾 `goahead &`（同时有 watchdog 等），锁定 Web 服务进程。
3. 模拟运行：`python fat.py <firmware>.bin`（brand 填 dlink；工具解包→识别架构 mipsel→建 QEMU 磁盘→网络 br0 192.168.0.1/br1 192.168.100.1）；`nmap 192.168.0.1` 确认只开 http 与 dns。
4. 摸 Web 目录：`web_mtn` 下有 cgi-bin、css、image、js 与各 html；先扫 `cgi-bin` 脚本是否免鉴权（如 ExportSettings.sh、upload_settings.cgi、GetDownLoadSyslog.sh、upload_firmware.cgi）。
5. IDA 打开 goahead：字符串搜 `/goform`、`/cgi-bin` 找 `websUrlHandlerDefine` 注册点（如 0x42424C），读注册表得到 `/HNAP1`（→ handle_HNAP1 0x42383C）、`/goform`（→ websFormHandler）、`/cgi-bin`（→ websCgiHandler）、`/EXCU_SHELL`（→ exec_shell）等 handler。
6. 审计自定义 handler：以 `/HNAP1` 为例，看它从 `wp+0x524` 取函数名、在函数表 `0x058C560` 里匹配后调用；dump 函数表（Login、SetMultipleActions、GetDeviceSettings、SetPasswdSettings 等）逐个看是否鉴权、是否把请求数据拼进 `system()`（如 `snprintf("%s", "echo '%s' >/var/hnaplog", POST)` → `system()`）。
7. 用 Burp 复现：抓登录包（`SOAPAction: http://purenetworks.com/HNAP1/Login`），再验证未授权动作与注入点。

## PoC

```bash
# 1) 解包
binwalk -Me DIR823GA1_FW102B03.bin
# squashfs 4.0 (xz) 解出标准 Linux 目录；Linux kernel version 3.10.9

# 2) 启动脚本定位 Web 服务
grep -n "goahead" squashfs-root/etc/init.d/rcS
#  ... goahead &

# 3) 全系统模拟（Firmware Analysis Toolkit）
python fat.py DIR823GA1_FW102B03.bin
#  Architecture: mipsel; Network interfaces: br0 192.168.0.1, br1 192.168.100.1

# 4) 端口与接口
nmap 192.168.0.1        # 80/http、53/dns
curl -i http://192.168.0.1/          # 首次访问向导 Wizard.html

# 5) IDA：从字符串做交叉引用
#   "/HNAP1" -> handle_HNAP1 (0x42383C)；注册点 0x42424C 连续调用 websUrlHandlerDefine
#   "/goform" -> websFormHandler；"/cgi-bin" -> websCgiHandler；"/EXCU_SHELL" -> exec_shell（lui 0x42 基址+偏移）
#   函数表 0x058C560: .word 名称指针 / .word 函数指针（Login、SetPasswdSettings、...）
```

## 变体与关联

- 关联：[[code-analysis-reverse-firmware-dlink-dir816-goahead-qemu-mipsel-emulation]]（goahead 固件的 qemu-mipsel chroot 仿真变体）；[[code-analysis-reverse-firmware-httpd-conf-preauth-cgi-surface]]（另一类 httpd 通过 alias/rewrite 配置枚举 pre-auth CGI）；[[code-analysis-reverse-firmware-jhttpd-cgi-table-idapython-dump]]（IDAPython dump CGI 表）；由本流程挖出的具体漏洞见 [[iot-dlink-dir823g-cve-2019-7298-hnap1-echo-system-command-injection]]、[[iot-dlink-dir823g-cve-2019-7297-hnap-getnetworktomographyresult-address-ping-command-injection]]、[[iot-dlink-dir823g-hnap1-setpasswdsettings-unauth-password-change]]、[[iot-dlink-dir823g-cgibin-unauth-settings-syslog-firmware]]。
- 变体：无 fat.py 时用 qemu-user + chroot 跑 goahead 二进制（可能需补 LD_PRELOAD/nvram）；字符串交叉引用同样适用于其他按前缀注册的嵌入式 Web 服务。
- 边界：模拟环境可能因 NVRAM/硬件依赖跑不完整；不同厂商 goahead 版本结构（wp 偏移、函数表位置）不同，需按实际固件重新定位。

## 检测与防御

- 对厂商/防御方：剥离符号并不能隐藏攻击面，URL 前缀字符串仍在 rodata；自定义 handler 与 HNAP 函数表应逐个做鉴权与输入校验，避免 `system()` 拼接请求数据。
- 审计侧：分析时同时关注运行态（模拟/串口日志）与静态交叉引用；对每个 handler 维护"鉴权有无 / 输入 sink"清单。
- 防护：管理接口限 LAN、关闭 WAN 管理、及时跟踪同型号固件的公开漏洞并升级。
