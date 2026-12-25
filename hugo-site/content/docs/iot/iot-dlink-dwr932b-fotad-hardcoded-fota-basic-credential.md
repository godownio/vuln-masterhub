---
id: iot-dlink-dwr932b-fotad-hardcoded-fota-basic-credential
title: D-Link DWR-932B fotad 固件升级客户端硬编码 Basic 认证凭证：qdpc:qdpc / qdpe:qdpe / qdp:qdp 以 Base64 常量写死
type: scenario
domain: iot
path: iot
technique: dlink-dwr932b-fotad-hardcoded-basic-auth
tags:
- iot
- router
- dlink
- fota
- firmware
- hardcoded-credentials
- basic-auth
- reverse-engineering
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1044
  verified_at: '2026-12-10T14:43:52+08:00'
  notes: 已对照原文与图22图24图25核对；base64_CAAC三组常量与Authorization Basic请求构造一致；凭证有效性未验证，卡内已标注low置信度
url: /docs/iot/iot-dlink-dwr932b-fotad-hardcoded-fota-basic-credential/
draft: false
kb_aliases:
- DWR-932B FOTA 凭证
- fotad 硬编码口令
- qdpc:qdpc
- qdpe:qdpe
- base64_CAAC
- 固件升级 Basic 认证
---

## 一句话结论

D-Link DWR-932B 的 FOTA 升级守护进程 `/sbin/fotad` 在与升级服务器通信时，把设备侧 HTTP Basic 凭证以 Base64 常量写死在 `base64_CAAC()` 里（`cWRwYzpxZHBj`→`qdpc:qdpc`，`cWRwZTpxZHBl`→`qdpe:qdpe`，`cWRwOnFkcA==`→`qdp:qdp`），并拼进 `Authorization: Basic %s` 请求头；任何拿到固件的人都能还原这些凭证，用于伪造设备身份、复现或干扰厂商 FOTA 升级请求。

## 原理

- **凭证来源**：反编译下载函数可见 `base64_CAAC((char *)&v180, dest, 128)` 生成认证信息，随后 `sprintf` 构造 `GET %s HTTP/1.1` + `Host: %s` + `Authorization: Basic %s` + `User-Agent: generic FOTA client` 的请求。`base64_CAAC` 按传入字符串选常量：`strcmp(s1,"qdpc")` 用 `cWRwYzpxZHBj`，`strcmp(s1,"qdpe")` 用 `cWRwZTpxZHBl`，否则 `cWRwOnFkcA==`。
- **为什么是明文等价**：Base64 只是编码，不是加密；解码即得到 `qdpc:qdpc`、`qdpe:qdpe`、`qdp:qdp` 三组用户名:口令。固件公开可下载，凭证对所有同型号设备相同。
- **可能的危害路径**：攻击者用这些凭证向厂商 FOTA 服务器发起与设备相同的固件查询/下载请求，冒充合法设备；若服务器仅凭 Basic 凭证识别设备，还可能进一步实施固件更新投毒或中间人（前提是服务器行为被验证）。
- **边界**：原文只做静态逆向，未对厂商服务器做任何真实请求，因此"凭证当前是否仍有效、服务器是否接受"未经证实；结论定位于"凭证可提取、请求格式可复现"这一层面。

## 触发条件

- 攻击者能获取该型号固件（厂商下载站公开）并逆向上传客户端。
- 厂商 FOTA 服务器仍接受这套 Basic 凭证（未经原文验证）。
- 攻击者具备向 FOTA 服务器发起 HTTPS/HTTP 请求的网络条件。

## 利用步骤

1. 解包固件，提取 `/sbin/fotad`（可用 binwalk/unsquashfs 或直接取 rootfs 内文件）。
2. 逆向定位 `base64_CAAC` 与下载函数；或直接 `strings fotad | grep -i "cWRw"` 找出 Base64 常量。
3. 解码：`echo cWRwYzpxZHBj | base64 -d` → `qdpc:qdpc`；同样得到 `qdpe:qdpe`、`qdp:qdp`。
4. 按逆向出的请求格式（`GET <固件URL> HTTP/1.1`、`Authorization: Basic <b64>`、`User-Agent: generic FOTA client`）用 curl 复现请求，核对服务器响应（仅在授权范围或自有环境进行）。
5. 记录凭证与请求/响应作为证据；不要对厂商生产服务器做大规模或破坏性操作。

## PoC

```bash
# 从 fotad 提取并解码硬编码凭证
strings fotad | grep -E "cWRw" 
for b in cWRwYzpxZHBj cWRwZTpxZHBl cWRwOnFkcA==; do echo -n "$b -> "; echo "$b" | base64 -d; echo; done
# 输出:
# qdpc:qdpc
# qdpe:qdpe
# qdp:qdp

# 按逆向格式复现升级查询请求（URL/路径需按固件内配置或抓包确定）
curl -v -H "Authorization: Basic cWRwYzpxZHBj" \
     -H "User-Agent: generic FOTA client" \
     "http://<fota-server>/<firmware-path>"
```

反编译证据（示意）：

```c
char *__fastcall base64_CAAC(const char *s1, char *dest, int n128) {
    if (!strcmp(s1, "qdpc")) { strncpy(dest, "cWRwYzpxZHBj", n128 - 1); return dest; }
    if (!strcmp(s1, "qdpe")) cWRwZTpxZHBl_ = "cWRwZTpxZHBl";
    else cWRwZTpxZHBl_ = "cWRwOnFkcA==";
    strncpy(dest, cWRwZTpxZHBl_, n128 - 1);
    return dest;
}
```

## 变体与关联

- 与 [[code-analysis-reverse-firmware-wayos-mqtt-ai-hardcoded-telnet-backdoor]]、[[iot-dlink-dir868lc-telnetd-alphanetworks-image-sign]] 同属"固件内硬编码凭据"家族：后两者面向设备登录，本卡面向厂商升级服务。
- 与 [[iot-zoom-ztp-mac-claim-malicious-firmware-takeover]] 的差异：ZTP 卡是协议缺陷导致恶意固件下发，本卡是升级客户端凭证泄露，可作为固件投毒链的前置原语。
- 变体：FOTA 客户端常见凭证位置包括 HTTP Basic、`X-Device-ID` 类头、URL 内嵌 token；审计时对下载/检查更新函数做数据流回溯到常量字符串。

## 检测与防御

- 检测：固件升级请求中出现固定 Basic 凭证或固定 User-Agent；同一凭证被大量不同源 IP 使用。
- 防御：为每台设备签发唯一凭证（证书/密钥，TLS 双向认证）；固件下载与校验使用签名，且私钥不落固件；服务端对升级请求做设备证书绑定与速率限制。
