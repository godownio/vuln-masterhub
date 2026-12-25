---
id: iot-protocol-smart-speaker-provisioning-udp-broadcast-userid-token-leak
title: 智能音箱配网账号同步凭据泄露：UDP 广播 255.255.255.255:50000（或语音播放）发送 userid/token/wifi SSID/密码，固定帧格式 byte0 组长/byte1 协议类型/byte2-5 各数组长度 + (byte&255)-32 变换，局域网监听 50000 端口即得身份凭据
type: scenario
domain: iot
path: iot/protocol
technique: smart-speaker-provisioning-udp-broadcast-credential-leak
tags:
- iot
- protocol
- smart-home
- speaker
- provisioning
- udp-broadcast
- credential-leak
- token
- userid
- wifi-provisioning
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1436
  verified_at: '2026-12-20T18:50:45+08:00'
  notes: 已对照原文与图 01/02/03/04 核对：doConnectDevice 的 model!=2→startProvision / model!=1→startEncodeAndPlayAudio 分支、UDP 255.255.255.255:50000 广播、帧格式 byte0-5（总长/协议类型/4 个数组长度）+ new byte=(byte&255)-32 变换、tg_app_env.xml 的 app_connect_mode 均与原文一致；原文未给抓包/解码脚本，是否可稳定嗅探取决于网络环境（未实测）
url: /docs/iot/protocol/iot-protocol-smart-speaker-provisioning-udp-broadcast-userid-token-leak/
draft: false
kb_aliases:
- 智能音箱配网 抓包
- 账号同步 泄露
- UDP 50000 广播
- 配网 token 泄露
- userid token 广播
- 语音配网 泄露
- 音箱配网身份劫持
- app_connect_mode
- tg_app_env.xml
---

## 一句话结论

某厂商（原文称厂商 A）的智能音箱在「账号同步」配网阶段把用户的 userid、token 和 Wi-Fi 的 SSID、密码用固定格式发给音箱：方式一是向 `255.255.255.255:50000` 发 UDP 广播（userid+token+ssid+密码），方式二是把同样的信息转成语音播放让音箱识别（同一套协议格式）；两种方式由本地 `sharedPreferences`（`tg_app_env.xml` 的 `app_connect_mode` 属性）决定。攻击者与受害者同局域网时监听 UDP 50000 即可拿到 userid 和 token（语音方式录下来按同一格式解），进而窃取用户身份凭据。

## 原理

- **场景**：账号同步 = 智能设备初次激活（或换绑用户）时，APP 把用户身份同步给设备并绑定（图 02：APP↔设备 拿设备 id/key；APP 把用户身份(token)、wifi 密码给设备；设备带 Token 向 Server 请求；Server 返回）。两类常见问题：① 怎么验证设备是否合法（device id 还是 device key？都容易泄露/伪造）；② 账号 Token 如何安全传输（设备此时尚未入网，经蓝牙/AP/其他）。
- **两种配网模式**：原文 APP 代码 `doConnectDevice(str, str2, str3, str4)` 里 `userid`、`authcode`、`ssid`、`password` 四个值按机型走不同分支：
  - `model != 2` → `mNetConfig.startProvision(ssid, password, userid, authcode)`（Wi-Fi 配网，走后文 UDP 广播）；
  - `model != 1` → `mSoundConfig.startEncodeAndPlayAudio(ssid, password, userid, authcode)`（声波/语音配网）。
- **协议格式（图 04）**：byte 数组从左到右为 4 个子数组：userid、token、ssid、password 相关：
  - byte0 = 整个组长度；byte1 = 协议类型；byte2 = Userid 数组长度；byte3 = Token 数组长度；byte4 = SSID 数组长度；byte5 = Pwd 数组长度；byte6… 之后是各数组内容；
  - **变换**：userid 值存储为 `new byte = (byte & 255) - 32`（即编码时每字节减 32，解码 `+32`）；token、ssid、password 数组同 userid 的变换格式。
- **为什么泄露**：UDP 广播（目的 255.255.255.255）在广播域内所有主机可见；报文是明文+可逆的固定字节变换而非加密；语音配网只是换介质，同一套固定「协议」格式，录到语音同样能还原。同一局域网内的攻击者只需抓 UDP 50000 端口即可同时拿到 userid+token+SSID+密码（含 Wi-Fi 密码）。
- **危害**：userid+token 即账号身份，可直接用于云端控制/劫持（见关联卡）。

## 触发条件

- 攻击者与正在配网的智能音箱/手机 APP 在同一局域网（同一广播域）内。
- 厂商 A 使用「UDP 广播 255.255.255.255:50000」或「语音播放」的账号同步方式（且 `app_connect_mode` 选了对应模式）。
- 攻击者能收发/嗅探该网段 UDP 50000（或能录到语音）。

## 利用步骤

1. 接入目标局域网，抓包过滤 UDP 端口 50000（如 tcpdump/Wireshark）。
2. 等用户在 APP 里依次配置 Wi-Fi（ssid、password）与账号（userid、authcode）完成配网。
3. 按帧格式解析广播：取 byte0 总长、byte1 协议类型、byte2–5 的 4 个数组长度 → 切出 userid/token/ssid/pwd 四段。
4. 对每段逐字节反变换 `b = (stored + 32) & 0xFF` 得到明文 userid、token、Wi-Fi SSID/密码。
5. 用 userid+token 冒充用户身份调用云端接口（见「IoT 云平台按 userid 判身份」卡）或接入其账号。
6. 若为语音配网：录下音箱配网阶段的编码语音，按同一协议格式解码（或直接重放语音让音箱/设备接收）。

## PoC

无代码 PoC（原文只有 APP 代码截图、协议格式图与流程示意）。关键事实：

```
帧格式（byte 数组）:
  byte0  整个组长度
  byte1  协议类型
  byte2  Userid 数组长度
  byte3  Token  数组长度
  byte4  SSID   数组长度
  byte5  Pwd    数组长度
  byte6+ userid / token / ssid / password 各数组内容

编码: stored = (byte & 255) - 32     # 解码: byte = (stored + 32) & 0xFF
```

```
广播: 255.255.255.255:50000 (UDP)
APP 侧参数: userid, authcode(即 token), ssid, password
代码: doConnectDevice(str, str2, str3, str4) →
      model != 2 → startProvision(ssid, password, userid, authcode)
      model != 1 → startEncodeAndPlayAudio(ssid, password, userid, authcode)
      （模式由 sharedPreferences: tg_app_env.xml 的 app_connect_mode 决定）
```

说明：原文未给出抓包/解码脚本；本卡只摘录原文信息，未复现。

## 变体与关联

- 同文云端身份劫持（拿到 userid/token 之后）：[[iot-protocol-smart-home-cloud-userid-single-factor-sequential-enumeration-hijack]]
- 同文局域网 miio 协议劫持：[[iot-protocol-miio-lan-handshake-token-leak-forge-header-checksum-control]]
- 同类「明文 UDP/局域网泄露凭据」卡：[[iot-protocol-ppcs-p2p-plaintext-udp-json-simulator]]
- 边界：需要同网段；语音模式需要录音/识别（原文未给出具体识别方法）。

## 检测与防御

- 厂商：配网凭证改用带认证的密钥协商（如 ECDH+签名）后加密传输，禁止明文广播 userid/token/wifi 密码；如必须广播，用一次性随机密钥/QR 码。
- 用户：配网时确保局域网可信（不要在公共 Wi-Fi 下配网）；配网后观察账号有无异常设备。
- 检测：局域网内出现 UDP 255.255.255.255:50000 大广播（含长随机 token 数组）可告警；抓包审计发现固定长度前缀帧 + 非打印字节，可解出 `byte+32` 后的可打印 userid/token。
- 管理面：限制广播风暴/端口隔离（AP isolation）可减轻同网段嗅探。
