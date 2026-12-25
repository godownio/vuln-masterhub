---
id: iot-tenda-ac15-setsambacfg-usbname-command-injection
title: Tenda AC15 /goform/SetSambaCfg usbName 命令注入：action=del 绕过条件，usbName 以分号拼接进 shell（CVE-2018-18728）
type: scenario
domain: iot
path: iot
technique: tenda-ac15-setsambacfg-usbname-command-injection
tags:
- iot
- router
- tenda
- command-injection
- firmware
- rce
- cve
cve:
- CVE-2018-18728
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1036
  verified_at: '2026-12-10T09:14:27+08:00'
  notes: 已对照原文：formSetSambaConf 处理 /goform/SetSambaCfg，action=del 绕过条件，usbName 填入 ;echo bkbqwq hello 命令注入成功；sink 函数名原文未展开，卡内已按行为标注 system/doSystemCmd 类；原文标题 CE-2018-18728 为 CVE 笔误，卡按 CVE-2018-18728 记录；与 iot-tenda-ac15-goform-telnet-command-injection 相似度 0.9144 但 CVE/入口/参数不同，dedup_review 理由成立；未验证：未运行 PoC
url: /docs/iot/iot-tenda-ac15-setsambacfg-usbname-command-injection/
draft: false
kb_aliases:
- CVE-2018-18728
- Tenda AC15 SetSambaCfg
- formSetSambaConf
- usbName 命令注入
- /goform/SetSambaCfg
---

## 一句话结论

Tenda AC15 的 `httpd` 处理 `POST /goform/SetSambaCfg` 时，`formSetSambaConf` 把 `usbName` 字段拼进 shell 命令执行，且只用一个分支条件保护：把 `action` 设为 `del` 即可进入该分支，`usbName` 填 `;echo bkbqwq hello` 这类带 shell 元字符的值就能在设备上执行任意命令。

## 原理

- **入口**：`/goform/SetSambaCfg` → `formSetSambaConf`；原文在 IDA 中定位到该函数，到达注入点"只需要绕过一个条件即可"——添加 `action` 字段并赋值为 `del`。
- **注入**：`usbName`（USB 共享名/配置名）被拼接进 `system`/`doSystemCmd` 一类 shell 命令（如删除 Samba 共享时按名字操作），没有对 `;`、`|`、`&`、`$()`、反引号等元字符做转义；原文 PoC 用 `usbName = ";echo bkbqwq hello"`，分号截断原命令后执行注入命令。
- **为什么能成功**：设备 `httpd` 通常以 root 运行，命令注入即 root RCE；表单字段来自请求体、无认证或弱认证即可到达该 handler。
- **原文证据**：PoC 直接 POST `action=del` 与带 `;echo` 的 `usbName` 后命令执行成功（截图）。

## 触发条件

- 目标为 Tenda AC15（原文复现固件 V15.03.1.16 同类管理面）；`/goform/SetSambaCfg` 路由可达。
- 能发送表单 POST（Cookie 携带 `password` 等，按原文 PoC）。
- `httpd` 以 root/高权限运行、注入点使用 shell 解析（`system`/`popen`）。
- 请求体按字节串/正确编码发送（原文提醒非字节串可能解析错误）。

## 利用步骤

1. 模拟/访问固件管理面，确认 `/goform/SetSambaCfg` 路由存在。
2. IDA 定位 `formSetSambaConf`，确认 `action` 分支条件与 `usbName` 拼入命令的 sink。
3. 发送 `POST /goform/SetSambaCfg`：`action=del`、`usbName=";echo bkbqwq hello"`。
4. 观察响应/设备侧命令输出（可用带外回连或写文件验证）。
5. 将命令换成反弹 shell/开启 telnet 等持久化操作。

## PoC

```python
import requests

url = "http://192.168.72.140/goform/SetSambaCfg"
data = {"action": "del", "usbName": ";echo bkbqwq hello"}
requests.post(url=url, cookies={"password": "12345"}, data=data)
```

```text
原文条件：UsbSambaCfg 分支需 action=del 才进入；
注入点：usbName 被拼进 shell 命令（sink 函数名原文未展开，按行为判定为 system/doSystemCmd 类）。
```

## 变体与关联

- 关联：同类 Tenda 命令注入（不同入口/版本）见 [[iot-tenda-ac15-goform-telnet-command-injection]]（CVE-2025-25632，`doSystemCmd("telnetd -b %s", lan.ip)`）、[[iot-tplink-wr740-httpdebug-backdoor-pty-cmd]]、[[iot-dlink-dir816-cve-2018-17066-date-cmd-injection]] 等。
- 关联：同批 Tenda AC15 栈溢出卡（binary/pwn/stack）：[[binary-pwn-stack-tenda-ac15-setpptpservercfg-startip-endip-arm-rop]] 等。
- 变体：`usbName` 可换 `$()`/反引号/`&&`；`action` 其他分支可能同样拼接字段。
- 边界：固件版本不同分支/字段可能变化；若 httpd 有输入过滤或非 root 运行，危害降低。

## 检测与防御

- 检测：`/goform/SetSambaCfg` 请求中 `usbName` 含 `;`、`|`、`&`、`$(`、反引号等 shell 元字符；`action=del` 且值异常；httpd 子进程出现 shell 命令。
- 防御：升级 Tenda 固件；管理面限制来源与强认证；对 `usbName` 做字符白名单与长度校验、用 `execve` 参数数组替代 shell 拼接；httpd 降权运行。
