---
id: mobile-ios-ssl-pinning-sslkillswitch2-disable-cert-validation
title: iOS App 抓包遇 SSL Pinning（Burp 报 unknown ca）：越狱设备装 SSL Killswitch 2 并打开 Disable Certificate Validation 绕过证书校验
type: scenario
domain: mobile
path: mobile/ios
technique: ios-ssl-pinning-sslkillswitch2-disable-cert-validation
tags:
- ios
- ssl-pinning
- ssl-pinning-bypass
- burp
- jailbreak
- sslkillswitch2
- mobile
- traffic-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1373
  verified_at: '2026-12-18T18:32:50+08:00'
  notes: '已对照原文全文与 31 张截图核对：Burp 报 Received fatal alert: unknown ca/certificate_unknown（图27）、越狱机 sftp 上传 com.nablac0d3.sslkillswitch2_0.12.deb 到 /var/root/Packages 并 dpkg -i（图28）、Settings→SSL Kill Switch 2→Disable Certificate Validation 开关（图29/30）、打开后 Burp 抓到 api.twitter.com 的 OAuth 请求（图31）均与原文一致；Burp CA 安装与证书信任设置步骤（图13-24）、代理 192.168.1.39:8282（图07/08）一致。dedup 复查：仅自身 duplicate，top related 均为 Android 侧 pinning 绕过卡，平台/工具链不同，非同一链。无来源 URL、无比赛名（原文为译文，出处仅留 staging）。未实测复现。'
url: /docs/mobile/ios/mobile-ios-ssl-pinning-sslkillswitch2-disable-cert-validation/
draft: false
kb_aliases:
- SSL Killswitch 2
- iOS SSL Pinning 绕过
- sslkillswitch2 deb
- Disable Certificate Validation
- Burp 抓不到 iOS 流量 unknown ca
- 越狱 iOS 抓包 SSL Pinning
- com.nablac0d3.sslkillswitch2
---

## 一句话结论

iOS App 启用 SSL Pinning 时，即使设备已安装并信任 Burp CA 证书，Burp Alerts 仍会报 `The client failed to negotiate an SSL connection to <host>:443: Received fatal alert: unknown ca`（或 `certificate_unknown`），App 流量抓不到；在越狱设备上安装 SSL Killswitch 2（`com.nablac0d3.sslkillswitch2_0.12.deb`，`dpkg -i`），再到 Settings → SSL Kill Switch 2 打开 `Disable Certificate Validation`，即可让 App 放行 Burp 的 MITM 证书，HTTPS 流量正常出现在 Burp 中。

## 原理

- **正常 HTTPS 抓包配置**：设备 Wi-Fi 设 HTTP 代理指向 Burp 监听（如 192.168.1.39:8282）；把 Burp CA（`http://burp` 下载 CA Certificate 或从 Burp 导出）作为描述文件安装到 iOS，再到 设置 → 通用 → 关于本机 → 证书信任设置 打开对该根证书的“完全信任”（仅安装描述文件不开启信任，HTTPS 会直接失败）。之后 Safari 的 HTTPS 流量可被 Burp 解密。
- **SSL Pinning 为什么挡住 Burp**：做 pinning 的 App 不信任系统信任库，而是校验内置的服务器证书/公钥或其 hash。Burp 作为 MITM 会用它自签的 CA 动态签发 `api.twitter.com` 的证书，App 校验失败并终止握手，TLS 警报回给 Burp，Burp 的 Proxy → Alerts 记录 `Received fatal alert: unknown ca` / `certificate_unknown`——这不是配置坏了，而是 pinning 生效的信号。
- **SSL Killswitch 2 的作用**：它是越狱 iOS 上的 tweak（基于 Frida），hook/替换系统网络栈（NSURLConnection/NSURLSession、Security.framework 的 SecTrustEvaluate 等）的证书校验逻辑，使证书/公钥固定校验恒通过（等于全局禁用证书验证）。于是 Burp 的自签证书被 App 接受，HTTPS 流量可被 Burp 解密看到（原文打开开关后看到 `api.twitter.com` 的 API 请求与 `Authorization: OAuth oauth_timestamp=..., oauth_signature=...` 头）。
- **前提**：设备已越狱（能 ssh root 登录、有 dpkg/Cydia）；未越狱或 App 用自实现/原生校验 + 反 hook 检测时该 tweak 可能失效，需要运行时 hook（Frida/objection 等）或改包。

## 触发条件

- iOS 设备已越狱，可 `ssh root@<iphone-ip>` 登录并有 dpkg；
- 设备与 Burp 同网段，Wi-Fi HTTP 代理已指向 Burp 监听端口（如 8282），且已在设备上安装并“完全信任” Burp CA 证书（否则普通 HTTPS 也抓不到）；
- App 启用了 SSL Pinning（Burp Alerts 出现 unknown ca/certificate_unknown 握手失败）；
- 目标是抓取该 App 的 HTTPS 流量做接口分析/漏洞挖掘。

## 利用步骤

1. Burp：Proxy → Options → Proxy Listeners 添加/编辑监听：端口 8282（>1023 且空闲），Bind to address 选与手机同网段的接口 IP（如 192.168.1.39）或所有接口；手机 Wi-Fi → HTTP PROXY 选 Manual，Server/Port 填该 IP 与端口。
2. 手机 Safari 访问 `http://burp` 下载 CA Certificate → 安装描述文件（输入锁屏密码确认）→ 设置 → 通用 → 关于本机 → 证书信任设置 打开该根证书开关（弹 Root Certificate 警告点 Continue）。
3. 验证：访问 `http://www.bbc.com` 看 Burp HTTP history 有流量；访问 https 站点确认信任生效。
4. 打开目标 App。若 Burp → Alerts 出现 `The client failed to negotiate an SSL connection to <host>:443: Received fatal alert: unknown ca` → App 做了 SSL Pinning。
5. 绕过：从 GitHub（nabla-c0d3/ssl-kill-switch2 releases）下载 deb（如 `com.nablac0d3.sslkillswitch2_0.12.deb`），sftp 传到 iPhone 的 `/var/root/Packages/`，`ssh root@<iphone-ip>` 后 `dpkg -i com.nablac0d3.sslkillswitch2_0.12.deb` 安装。
6. 手机 设置 → SSL Kill Switch 2 → 打开 `Disable Certificate Validation`。
7. 重新启动目标 App，Burp 的 Proxy → HTTP history / Intercept 中即可看到其 HTTPS 请求（原文可见 `api.twitter.com` 的 OAuth 请求）。

## PoC

```text
# 1) 手机 Wi-Fi 代理 -> 192.168.1.39:8282；访问 http://burp 下载 CA 并到
#    设置 -> 通用 -> 关于本机 -> 证书信任设置 打开完全信任
# 2) Burp -> Proxy -> Alerts 看到 pinning 抛错：
#    The client failed to negotiate an SSL connection to api.twitter.com:443: Received fatal alert: unknown ca

# 3) 越狱设备安装 SSL Killswitch 2
sftp root@<iphone-ip>
  cd Packages/
  put com.nablac0d3.sslkillswitch2_0.12.deb
  bye

ssh root@<iphone-ip>
  cd Packages/
  dpkg -i com.nablac0d3.sslkillswitch2_0.12.deb
  exit

# 4) 设置 -> SSL Kill Switch 2 -> Disable Certificate Validation 打开
# 5) 重启 App，Burp 中可见 api.twitter.com 的 HTTPS 请求
```

## 变体与关联

- 变体：手动绕过 SSL Pinning（运行时 hook 证书校验）是运行时分析篇的内容；Frida/objection（`objection -g <bundle> explore` 的 `ios sslpinning disable`）可作替代工具。
- 关联：[[mobile-ios-proxy-detection-getproxystatus-hook-bypass]]（App 检测系统代理导致抓包无流量）、[[mobile-ios-proxy-script-response-tamper-feature-unlock]]（抓包后用代理脚本篡改响应）。
- 关联（Android 侧同主题）：[[mobile-android-ssl-pinning-bypass-cert-frida]]、[[mobile-android-frida-sslcontext-repinning-custom-ca]]、[[mobile-android-ssl-pinning-smali-check-servertrusted-remove-repack]]。
- 边界：需越狱设备（dpkg 路径）；App 若用原生实现或反越狱/反 hook 检测，SSL Killswitch 2 可能无效；iOS 12+ 必须在 证书信任设置 里手动打开完全信任，只装描述文件不够。
- 边界：Burp 监听端口要选 >1023 且未被占用，Bind 到手机可达的网卡地址；HSTS 只影响 HTTP 降级，不影响此证书信任链路。

## 检测与防御

- 检测（App 侧）：除证书/公钥 pinning 外叠加运行时 hook 检测、越狱检测、调试器检测、完整性校验，并审计是否存在可绕过 pinning 的全局禁用验证行为。
- 防御：关键接口用 mTLS/服务端签名/请求签名，不把安全只押在 pinning 上；pinning 被绕过也只是提高分析成本。
- 蓝队/分析侧：把 Burp Alerts 的 unknown ca 视为 pinning 生效信号，按本卡路径切换绕过方案，避免在证书配置上白费时间。
