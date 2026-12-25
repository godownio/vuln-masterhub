---
id: ctf-forensics-wifi-wlansvc-profile-psk-airdecap
title: 从 Windows 内存镜像恢复 WiFi 配置文件与 PSK：Wlansvc keyMaterial + GUID 压缩包口令，airdecap-ng 解密 WPA 抓包
type: scenario
domain: ctf
path: ctf/forensics
technique: memory-wlansvc-profile-psk-airdecap-wpa-decrypt
tags:
- ctf
- forensics
- memory
- volatility
- wifi
- wpa2
- wlansvc
- airdecap
- filescan
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V881
  verified_at: '2026-11-17T00:41:03+08:00'
  notes: 已对照原文与 14-22 图核对 Win standalone filescan pyinstaller 报错改 Linux standalone、My_Wifi.zip 偏移 0x3fdc38c8、Interfaces GUID {529B7D2A-05D1-4F21-A001-8F4FF817FC3A} 解压、XML keyMaterial 233@114514_qwe（protected false）、aircrack 握手确认与 airdecap-ng 解密 1252 个 WPA 包；PoC 未复跑。
url: /docs/ctf/forensics/ctf-forensics-wifi-wlansvc-profile-psk-airdecap/
draft: false
kb_aliases:
- Wlansvc Profiles 取证
- keyMaterial 取 WiFi 密码
- 无线网络连接 XML
- GUID 作压缩包密码
- airdecap-ng 解密 WPA 流量
---

## 一句话结论

WPA/WPA2 抓包默认加密，需要 ESSID 与 PSK 才能解密；在 Windows 内存镜像中用 `filescan` 找到 `\ProgramData\Microsoft\Wlansvc\Profiles\Interfaces\{GUID}\...` 的无线配置文件（或含配置的压缩包），从中取出 `<keyMaterial>` 的明文 PSK（压缩包密码可能是网卡 GUID），再执行 `airdecap-ng <cap> -e <ESSID> -p <PSK>` 即可得到可读的明文流量。

## 原理

- **WPA2-PSK 解密条件**：无线帧用四次握手协商出的会话密钥加密；会话密钥由 PSK、ESSID、ANonce/SNonce 与握手报文推导。抓包里至少要有完整的一组 EAPOL 四次握手（`aircrack-ng` 会显示 `WPA (1 handshake)`），外加正确的 PSK，才能离线解密数据帧。
- **Windows 保存的无线配置**：Windows 的 WLAN AutoConfig 服务把每个无线配置存为 XML，路径在 `C:\ProgramData\Microsoft\Wlansvc\Profiles\Interfaces\<接口GUID>\`；XML 中的 `keyMaterial` 即预共享密钥。Windows 7 时代常为明文（`<protected>false</protected>`），较新系统可能用 DPAPI 保护。
- **内存镜像的价值**：这些 XML 与压缩包会作为文件对象/缓存驻留内存，`filescan` 能枚举出路径并按关键词（SSID、`Interfaces`）过滤；`dumpfiles` 按偏移导出后即可离线查看。
- **GUID 的来源**：接口 GUID 既是配置文件目录名，也可能是题目压缩包的口令提示（“password is Network Adapter GUID”）。在本机可用 `getmac /V /S 127.0.0.1` 查看各网卡的传输名称 `\Device\Tcpip_{GUID}` 对照格式；在内存镜像里则直接从 `...\Interfaces\{GUID}` 路径中得到。
- **解密工具**：`airdecap-ng` 用 ESSID+PSK 解密 802.11 数据帧并写出去掉无线封装的新 pcap，随后可用 Wireshark 正常分析 HTTP 等应用层内容。

## 触发条件

- 已获得 Windows 内存镜像（本例 Win7SP1x86_23418），Volatility 可解析文件对象。
- 已获得对应的 WPA/WPA2 无线抓包，且包含至少一组完整四次握手。
- 内存镜像中存在无线配置（`Wlansvc\Profiles\Interfaces` 下的 XML 或含该 XML 的压缩包），PSK 未被 DPAPI 保护或可解。

## 利用步骤

1. `imageinfo` 确定 profile；若 Windows standalone 版 `filescan` 报 pyinstaller `IOError: [Errno 0] Error`，改用 Linux standalone 版（`volatility_2.6_lin64_standalone`）。
2. `filescan | grep <SSID 或 Interfaces>` 定位无线配置/压缩包路径；记录文件对象偏移。
3. `dumpfiles -Q <offset> -n --dump-dir=./` 导出；压缩包按提示用 GUID 作密码解压，得到 `无线网络连接-<SSID>.xml`。
4. 打开 XML 读取 `<name>`（SSID）与 `<keyMaterial>`（PSK），确认 `<authentication>WPA2PSK</authentication>`、`<encryption>AES</encryption>` 等参数。
5. `aircrack-ng <cap>` 确认 ESSID、BSSID 与握手是否存在（无需爆破）。
6. `airdecap-ng <cap> -e <ESSID> -p <PSK>` 生成 `*-dec.cap`；用 Wireshark 打开解密后的流量分析 HTTP/应用层内容。
7. 记录 XML 来源路径、GUID、ESSID/PSK 与解密命令作为证据。

## PoC

```bash
# 1) 内存镜像中找无线配置相关文件（Linux standalone 版本可避开 pyinstaller 报错）
./volatility_2.6_lin64_standalone -f "Windows 7-dde00fa9.vmem" \
  --profile=Win7SP1x86_23418 filescan | grep -i "My_Wifi\|Interfaces"

# 2) 导出命中的压缩包/XML
./volatility_2.6_lin64_standalone -f "Windows 7-dde00fa9.vmem" \
  --profile=Win7SP1x86_23418 dumpfiles -Q 0x000000003fdc38c8 -n --dump-dir=./

# 3) 用 GUID 作密码解压，读取 XML
unzip -P '{529B7D2A-05D1-4F21-A001-8F4FF817FC3A}' file.None.0x8862e008.My_Wifi.zip
grep -E "name>|keyMaterial|authentication|encryption" 无线网络连接-My_Wifi.xml

# 4) 确认握手并解密 WPA 抓包
aircrack-ng 1.cap
airdecap-ng 1.cap -e My_Wifi -p '233@114514_qwe'
```

## 变体与关联

- 变体：较新 Windows 的 `keyMaterial` 可能为 DPAPI 加密（`<protected>true</protected>`），需结合用户主密钥解密；也可从注册表 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles` 或 WLAN API 获取配置。
- 关联：[[ctf-forensics-pcap-wifi-router-takeover-chain]]（无线抓包中的 EAPOL/LuCI/DNS/反弹 shell 分析）、[[pentest-initial-access-wpa2-psk-deauth-handshake-crack]]（无 PSK 时的握手爆破路径）、[[defense-forensics-ios-wifi-plist-nsdate-first-join]]（手机侧 WiFi 配置取证）、[[ctf-forensics-volatility-filescan-wallpaper-atbash-cmdscan]]（filescan+dumpfiles 通用流程）。
- 边界：抓包中没有完整握手时无法解密；PSK 错误或 SSID 含隐藏/非标准编码时 `airdecap-ng` 会失败；企业级 WPA2-Enterprise 需用户凭据而非 PSK。

## 检测与防御

- 取证侧：无线配置含明文 PSK，属敏感证据，需加密保管；记录导出偏移与原始路径，保证可复现。
- 防御侧：终端启用 BitLocker 保护离线磁盘/内存转储；较新系统开启 DPAPI 保护无线密钥；企业环境使用 WPA2/WPA3-Enterprise 与证书，避免共享 PSK；限制内存转储能力并审计。
