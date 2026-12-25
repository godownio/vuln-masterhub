---
id: mobile-android-builtin-proxy-smali-constant-systemproperty-hook-capture
title: APP 内置固定代理的抓包重定向：改 smali 代理 IP/端口常量或 hook System.setProperty 指向抓包机，并 nop isWifiProxy 检测
type: scenario
domain: mobile
path: mobile/android
technique: android-builtin-proxy-redirect-smali-systemproperty-hook
tags:
- android
- proxy
- traffic-capture
- smali
- repackage
- xposed
- proxy-detection
- mitm
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1200
  verified_at: '2026-12-14T00:43:35+08:00'
  notes: 已对照原文全文与6张图片核对：内置Address代理n.a(host,port)、smali改0x22b8与IP常量、hook System.setProperty、isWifiProxy检测与nop绕过均与原文一致；dedup工具返回空候选，人工核对两张既有代理/VPN检测卡确为不同检测层；原文未对具体APP演示修改后抓包成功，保留confidence medium；未在本机复现
url: /docs/mobile/android/mobile-android-builtin-proxy-smali-constant-systemproperty-hook-capture/
draft: false
kb_aliases:
- 客户端内置代理
- APP 固定代理抓包
- smali 改代理 IP 端口
- System.setProperty http.proxyHost
- isWifiProxy 检测绕过
- 代理检测 nop
---

## 一句话结论

有些 APP 不读取系统代理，而是在代码里把 HTTP 客户端固定指向自己配置的代理地址（如从内部配置取 `Address.getHost()/getPort()` 后 `n.a(host, port)`），此时设置系统代理或常规抓包配置都抓不到包；可反编译定位该处代码，把 smali 中的 IP/端口常量改成抓包机地址后重打包，或用 Xposed/Frida hook `System.setProperty` 把 `http.proxyHost/http.proxyPort` 指到抓包机；若 APP 用 `isWifiProxy` 之类读取系统属性检测代理并阻断发送，则修改或 nop 掉检测方法使其恒返回 false。

## 原理

- **代理生效层次**：系统代理只是给遵守系统设置的网络栈用的默认值；APP 若自建 `Address`/`Proxy` 并在发起请求时显式传入，系统代理设置会被忽略，表现为 Burp 收不到任何包。
- **smali 常量重定向**：反编译 APK 后在设置代理的代码附近可看到 `const-string` 形式的 IP 与端口常量（原文示例把端口 `0x22b8`（8888）与 `192.168.0.101` 设为抓包机），把这两处改掉即让 APP 的固定代理指向测试者。
- **System.setProperty 重定向**：若 APP 的网络栈最终读取 `http.proxyHost/http.proxyPort`，可在 Xposed/Frida 中提前设置 `System.setProperty("http.proxySet","true")`、`http.proxyHost`、`http.proxyPort`，把代理改到本地抓包机，避免改包。
- **代理检测的绕过**：`isWifiProxy` 一类方法读取 `System.getProperty("http.proxyHost")` 或 `android.net.Proxy.getHost()`，只要代理地址非空且端口非 -1 就判定"开了代理"并停止发送。把该方法 smali 改为恒 `return false`（或 nop 调用点）即可让流量正常发出。
- **为何成立（本质）**：抓包失败不一定是证书问题，也可能是"流量根本没走代理"；先确认 APP 是否自设代理/是否检测代理，再在对应的代码层改常量或改检测结果，比盲目换抓包工具更有效。

## 触发条件

- 已获得可反编译的 APK（未加壳或已脱壳），或具备 Xposed/LSPosed/Frida 注入环境。
- APP 使用内置固定代理（非系统代理）或存在代理检测逻辑。
- 修改后能重打包并通过签名校验（否则需同时处理签名校验），或选择动态 hook 路线。
- 抓包机与设备网络可达，HTTPS 场景还需完成证书信任与 pinning 绕过。

## 利用步骤

1. 先确认现象：设置系统代理后 Burp 无包、APP 请求仍直连或报网络错误，排除证书问题后怀疑内置代理/代理检测。
2. `apktool d` 反编译 APK，在 JEB/jadx 中定位发起请求前设置代理的代码（`Address`/`Proxy`/`setProperty`），以及 `isWifiProxy` 等检测方法。
3. 修改 smali：把代理 IP/端口 `const-string`/`const` 常量改为抓包机地址与端口；对检测方法改为 `return false` 或删除检测分支。
4. `apktool b` 重打包并用测试签名重签（若 APP 有签名校验需叠加绕过），安装后重新抓包。
5. 或走动态路线：Xposed/Frida hook `System.setProperty` 设置 `http.proxyHost/Port`，并 hook `isWifiProxy` 返回 false。
6. 验证 Burp 能收到请求后，再处理 SSL pinning/mTLS 等更高层机制。

## PoC

smali 常量重定向（原文示例）：

```smali
const v0, 0x22b8                     # 8888，改为抓包机端口
const-string v1, "192.168.0.101"     # 改为抓包机 IP
```

动态设置代理（Xposed/Java 代码片段，原文思路）：

```java
System.setProperty("http.proxySet", "true");
System.setProperty("http.proxyHost", "10.1.1.199");
System.setProperty("http.proxyPort", "80");
```

代理检测方法（原文示例）：

```java
private boolean isWifiProxy() {
    final boolean IS_ICS_OR_LATER = Build.VERSION.SDK_INT >= Build.VERSION_CODES.ICE_CREAM_SANDWICH;
    String proxyAddress;
    int proxyPort;
    if (IS_ICS_OR_LATER) {
        proxyAddress = System.getProperty("http.proxyHost");
        String portStr = System.getProperty("http.proxyPort");
        proxyPort = Integer.parseInt((portStr != null ? portStr : "-1"));
    } else {
        proxyAddress = android.net.Proxy.getHost(this);
        proxyPort = android.net.Proxy.getPort(this);
    }
    return (!TextUtils.isEmpty(proxyAddress)) && (proxyPort != -1);
}
```

绕过：把该方法改为 `return false`，或 hook 调用点跳过判断。

## 变体与关联

- **变体**：不改常量也可 hook 该配置对象的 `getHost/getPort` 返回抓包机地址；native 层设置代理时需 hook .so 或改配置文件。
- **关联**：[[mobile-android-app-proxy-vpn-detection-bypass-transparent-proxy]]（`Proxy.NO_PROXY`/`tun0`/`ppp0` 检测用 VPN 或 iptables 透明转发，与本卡的"APP 自设代理/检测系统属性"是不同检测层）；[[mobile-android-algorithm-aide-hide-proxy-vpn-dialog-block]]（Xposed 模块隐藏系统代理/VPN 状态并屏蔽检测弹窗）；[[mobile-android-ssl-pinning-bypass-cert-frida]]（流量走通代理后的证书固定绕过）。
- **边界**：APP 在 native 层设置代理或做完整性自校验时，改 smali 会失败；重打包后签名变化可能触发签名校验；检测逻辑若由服务端下发或混淆严重，定位成本高。

## 检测与防御

- **防御**：APP 侧不要把代理配置写死在客户端；对代理/VPN 检测结果做服务端交叉校验；增加完整性校验与签名校验，防止重打包。
- **检测（测试侧）**：抓包无流量时检查 APP 是否显式设置 `Proxy`/`Address`、是否读取 `http.proxyHost`；对反编译产物搜索 `setProperty("http.proxy`、`isWifiProxy`、`Proxy.NO_PROXY` 等特征。
- **审计**：客户端网络库初始化代码中代理相关调用应可配置，不应硬编码第三方地址。
