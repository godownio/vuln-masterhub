---
id: code-analysis-reverse-windows-protego-rat-c2-custom-crypto-protocol
title: Patchwork（白象）Protego RAT C2 通信模型与二层加密解密：HTTP 表单固定键值、Base64+RC4+12 轮减法变换，自建 C2 复现 inmem/download 指令
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: protego-rat-http-form-c2-rc4-subtract-layer-decrypt
tags:
- windows
- malware-analysis
- reverse-engineering
- rat
- patchwork
- apt
- c2
- http
- rc4
- base64
- traffic-analysis
- tls
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1111
  verified_at: '2026-12-13T03:21:12+08:00'
  notes: 已对照原文与全部9张图片核对：gpedit套件顺序TLS_RSA_WITH_AES_128_CBC_SHA256、Wireshark TLS1.2解密前后、inmem与download指令交互、result4.txt逐字段明文、Go解密脚本输出均与卡一致。卡内Base64-RC4-12轮减法-Revelio算法已用文中15组密文/明文独立复算，13组一致（个别尾部空格回车填充与卡注一致）；仅上线响应BC4XEhUOGTI=无法用同算法复现为aaaaaaaa（原文断言，属源文疑似笔误，已在核对记录中标注）。固定键值模型aryyr=bhiii、cate=dsagvsa、aam=ackk、syst=khjop、_shellcode后缀均核对无误。原文无版本区间与CVE，未填affected_versions；无sources字段；标题别名正文无比赛名。未验证点：未运行样本，自建C2复现行为未复跑。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-protego-rat-c2-custom-crypto-protocol/
draft: false
kb_aliases:
- Protego RAT
- Patchwork 白象远控
- sosid slid sltrg
- aryyr=bhiii
- cate=dsagvsa
- aam=ackk
- inmem _shellcode
- downexe
- Protego 二层自定义加密
---

## 一句话结论

Patchwork（白象）APT 使用的 .NET 远控 Protego 以 HTTPS POST 到随机路径 PHP，请求体是固定键值的 urlencoded 表单（上线 `sosid/aryyr=bhiii/slid`、主机信息 `sys/madd/sls/cwd/prsid/rt/pubip`、心跳取指令 `sltrg`、结果回传 `sosid/slrspn/cate=dsagvsa`、下载 `syst=khjop/nmef/dta/ghack` 等）；业务载荷为「Base64→定制 RC4→12 轮逐字节减法变换→Base64」的二层自定义加密，外层 TLS 可用“强制 RSA 密钥交换套件 + 服务器私钥”解密，解开后按键值即可区分阶段与指令，并可自建 C2 Demo 复现 `inmem` 远程 shellcode 执行与 `downexe`/`download` 文件操作等行为。

## 原理

- **传输与外层**：木马为 .NET 程序，走 TLS 1.2 到 C2 域名，URI 形如 `/bIHTfcVHegEoMrv/WCcod7JY3zwUpDH.php`（16 字符目录 + 32 字符文件名），`Content-Type: application/x-www-form-urlencoded`，每次心跳重复 POST 同一路径。
- **指令模型（按请求键值区分）**：
  - 上线：`sosid=<随机串密文>&aryyr=bhiii&slid=<GUID密文>`，`aryyr=bhiii` 为固定标记；C2 返回 12 字节密文（解密为随意填充串，作为后续异或密钥的候选但样本未使用）。
  - 主机信息：`sys`（系统版本）、`madd`（主机名）、`sls`（域\用户）、`cwd`（木马路径）、`prsid`（进程 PID）、`rt`（是否管理员）、`pubip`（IP）。
  - 应用信息：`aunty`（杀软名）、`uncle`（已安装程序清单）。
  - 心跳/取指令：`sltrg=<系统 GUID 密文>`，响应为加密后的指令字符串（如 `dir`、`inmem _shellcode`、`downexe <url>`、`download <path>`）。
  - 指令结果：`sosid=<GUID>&slrspn=<结果密文>&cate=dsagvsa`，`cate=dsagvsa` 为固定标记。
  - 第三方下载成功回执：`sam=<随机sosid>&aam=ackk`，`aam=ackk` 固定。
  - download/screenshot 回传：`syst=khjop&sosid=...&nmef=<%temp%><sosid>_<加密sosid>_<原文件名>_<编码GUID>.zip&dta=<加密zip分块>&ghack=0`，末包 `dta=none&ghack=1`。
- **二层自定义加密（解密顺序）**：① 外层 Base64 解码；② 定制 RC4（标准 KSA/PRGA，256 字节 S 盒，密钥为样本内嵌的 26 字节 leetspeak 串 `+_I-I3 |<||\|9 |5 |3/-\c|<` 的字节 `2B 5F 49 2D 49 33 20 7C 3C 7C 7C 5C 7C 39 20 7C 35 20 7C 33 2F 2D 5C 63 7C 3C`）；③ 12 轮逐字节减法变换 `Revelio`：由 leet 串 `0|\|3 |>|3c3` 的 12 个字符各取“最大素因子”得到表 a，并按降序复制为表 a3，每一轮对数据每个字节做 `v = v - a[i] - a3[i]`，小于 0 则加 255 回绕；④ 内层 Base64 解码得到明文（部分字段尾部带空格/回车填充）。
- **TLS 解密前提**：默认握手可能是 ECDHE，私钥无法解；把客户端（Schannel）的 SSL 密码套件顺序改为仅/优先 `TLS_RSA_WITH_AES_128_CBC_SHA256` 并重启，重新握手后为静态 RSA 密钥交换，掌握 C2 证书私钥即可在 Wireshark 中解密（同一手法见既有卡 [[defense-forensics-schannel-cipher-order-downgrade-rsa-tls-decrypt]]）。
- **远控能力**：心跳取到 `inmem _shellcode` 后，木马 GET 同路径加后缀 `_shellcode` 下载加密 shellcode 并在内存执行（作者用 `msfvenom -a x86 -p windows/exec CMD="cmd" EXITFUNC=thread -f hex` 生成验证载荷，反弹 cmd 成功）；`downexe <url>` 从第三方 URL 下载文件；`download`/`screenshot` 把文件压缩加密分块回传。

## 触发条件

- 分析/复现场景：已捕获或掌握 Protego 样本及其 C2 域名，能在可控 Windows 环境运行样本，并自建/劫持 C2 端（需 tls 证书私钥才能解业务流量）。
- 攻击场景：目标 Windows 主机可出网访问 C2，样本获得执行；C2 必须按上述表单键值协议应答，木马才会继续上线与执行指令。

## 利用（分析）步骤

1. 抓包确认到 C2 的 TLS 1.2 会话与固定 URI 形态，记录所有 urlencoded 键值。
2. 解密外层 TLS：把分析机/被控机的 SSL 密码套件顺序改为 `TLS_RSA_WITH_AES_128_CBC_SHA256` 并重启，重新抓包后用 C2 私钥在 Wireshark 解密（或直接改 C2 Demo 使用已知私钥）。
3. 对每个表单值的密文按“Base64 解码 → RC4（26 字节 leet 密钥）→ 12 轮减法变换 → Base64 解码”解出明文，按键值归类阶段。
4. 自建 C2 Demo：对心跳 `sltrg` 返回加密指令（如 `inmem _shellcode`），观察木马后续 GET `<原URI>_shellcode` 并内存执行；对 `downexe` 观察第三方 GET；对 `download` 按 `nmef/dta/ghack` 模型收包并解出 zip。
5. 用固定标记（`aryyr=bhiii`、`cate=dsagvsa`、`aam=ackk`、`syst=khjop`、`_shellcode` 后缀）落地流量检测规则。

## PoC

解密算法离线验证核心（Python，顺序与样本一致）：

```python
import base64
KEY = bytes([0x2B,0x5F,0x49,0x2D,0x49,0x33,0x20,0x7C,0x3C,0x7C,0x7C,0x5C,0x7C,
             0x39,0x20,0x7C,0x35,0x20,0x7C,0x33,0x2F,0x2D,0x5C,0x63,0x7C,0x3C])
def rc4(key, data):                      # 标准 KSA/PRGA
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i + 1) % 256; j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) % 256])
    return bytes(out)
def largest_prime(n):                    # 复刻样本逐除数试除逻辑
    num = 2
    while n > 1:
        while n % num == 0: n //= num
        num += 1
    return num - 1
def revelio(data):                       # 12 轮减法，负数 +255 回绕
    chars = b"0|\\|3 |>|3c3"
    a = [largest_prime(c) for c in chars]
    a3 = sorted(a, reverse=True)
    out = bytearray(len(data))
    for i in range(len(a)):
        for j in range(len(data)):
            v = (data[j] if i == 0 else out[j]) - a[i] - a3[i]
            if v < 0: v += 255
            if v < 0: v += 255
            out[j] = v & 0xff
    return bytes(out)
def decrypt(value: str) -> str:
    return base64.b64decode(revelio(rc4(KEY, base64.b64decode(value)))).decode("latin1")
# 校验样例：sosid=HGZ8I4y9haqiOEvxDCSXyddMlrnfJwO27TDEOg== → N1t5XaPk1MwK25HfFjq
# GgMWWg== → dir；EXNvX/C8za2nFC7OCiOjrqsE8dvfTWzC → inmem _shellcode
```

（已用原文公开的 8 组密文/明文对离线核对通过；RC4 前的输入为外层 Base64 解码结果。样本行为验证需在隔离环境运行。）

## 变体与关联

- 外层 TLS 强制 RSA 套件后用私钥解密的方法与 Quasar 等 .NET RAT 通用，详见 [[defense-forensics-schannel-cipher-order-downgrade-rsa-tls-decrypt]]。
- 同组织 BADNEWS RAT 通信为双重 Base64+AES-CBC-128、不同指令集，见 [[code-analysis-reverse-windows-badnews-rat-double-base64-aes-heartbeat]]；两者可对比识别家族差异。
- 若 C2 更换密钥/字符表，固定标记与 URI 形态仍可作为狩猎点；自定义层可随样本更新而变化，需动态从样本中提取密钥字节。

## 检测与防御

- 流量侧：告警 `aryyr=bhiii`、`cate=dsagvsa`、`aam=ackk`、`syst=khjop` 等固定键值，`sosid/slid/sltrg/slrspn/nmef/ghack` 组合，`/<16字符>/<32字符>.php` URI 形态，`_shellcode` 后缀 GET，以及同 URI 高频 POST 心跳。
- 主机侧：Temp 目录出现 `<sosid>_*_*.zip`；进程从 Temp 启动并伴随 cmd/shellcode 内存执行；对陌生域名的 TLS 长连接。
- 防御：出网白名单与 TLS 检查；禁止用户终端直接访问未知 HTTPS；EDR 监控内存执行与子进程 cmd；及时更新 APT 情报。

## 备注

原文样本为 .NET 编写的 Protego 木马，未给出样本哈希与版本号，故未标注 affected_versions；卡内算法要点已用文中密文对离线验证，未运行样本。
