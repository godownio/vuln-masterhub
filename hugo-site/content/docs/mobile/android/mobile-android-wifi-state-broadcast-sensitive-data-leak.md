---
id: mobile-android-wifi-state-broadcast-sensitive-data-leak
title: Android 系统 WiFi 广播泄漏敏感数据（CVE-2018-9489）：任意应用注册 BroadcastReceiver 免权限拿真实 MAC、SSID/BSSID、本地 IP 与 DNS，绕过 Android 6+ 的 API 限制
type: scenario
domain: mobile
path: mobile/android
technique: android-wifi-system-broadcast-sensitive-data-leak
tags:
- android
- broadcast
- wifi
- information-disclosure
- privacy
- mac-address
- bssid
- ssid
- permission-bypass
- mobile
cve:
- CVE-2018-9489
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
affected_versions: 所有 Android 版本（Android P / 9 之前均受影响，含部分厂商分支）；Android P / 9 起修复
verification:
  verified_by: verifier-V1430
  verified_at: '2026-12-20T15:34:11+08:00'
  notes: 已对照原文核对：NETWORK_STATE_CHANGED_ACTION/WIFI_P2P_THIS_DEVICE_CHANGED_ACTION 两个系统广播、免 ACCESS_WIFI_STATE/定位权限、Android 6+ API 假 MAC 02:00:00:00:00:00 而 P2P 广播仍带真实 MAC、多设备/多版本与 FireOS 分支实测、图06 广播字段（SSID 9902431943、BSSID 74:da:38:2b:23:a8、192.168.1.10/24、DNS 10.0.100.10）均与原文一致；affected_versions『所有 Android 版本（Android P / 9 之前均受影响，含部分厂商分支）；Android P / 9 起修复』与原文表述一致。未实测。
url: /docs/mobile/android/mobile-android-wifi-state-broadcast-sensitive-data-leak/
draft: false
kb_aliases:
- CVE-2018-9489
- Android WiFi 广播泄漏
- NETWORK_STATE_CHANGED_ACTION 泄漏
- WIFI_P2P_THIS_DEVICE_CHANGED_ACTION
- 免权限获取真实 MAC 地址
- Android 6 MAC 地址绕过
- WiFi 状态广播窃听
- android.net.wifi.STATE_CHANGE
---

## 一句话结论

Android 系统的 WiFi 状态广播（`WifiManager.NETWORK_STATE_CHANGED_ACTION`，action 为 `android.net.wifi.STATE_CHANGE`；`WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION`，action 为 `android.net.wifi.p2p.THIS_DEVICE_CHANGED`）会把设备 WiFi 的 SSID、BSSID、**真实 MAC 地址**、本地 IP、网关/路由、DNS 服务器等信息投递给设备上所有应用。应用无需申请 `ACCESS_WIFI_STATE` 或定位权限，只要动态注册一个 BroadcastReceiver 就能拿到；在 Android 6.0+ 上即使 `WifiManager` API 已返回假 MAC（`02:00:00:00:00:00`），P2P 广播里仍带真实 MAC。编号 CVE-2018-9489，Android P / 9 起修复，旧版本官方不再修补。

## 原理

- Android 用 Intent 广播做进程间/系统级通信。系统在两个广播里携带 WiFi 敏感信息：
  - `android.net.wifi.STATE_CHANGE`（`WifiManager.NETWORK_STATE_CHANGED_ACTION`）：携带 `NetworkInfo`（连接状态）、`WifiInfo`（SSID、BSSID）与 `linkProperties`（接口名 `wlan0`、LinkAddresses 本地 IP、Routes 网关、DnsAddresses、Domains、MTU 等）。
  - `android.net.wifi.p2p.THIS_DEVICE_CHANGED`（`WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION`）：携带 WiFi Direct 本机设备信息，包含设备**真实 MAC 地址**。
- 这两个是系统发出的隐式广播，任何应用注册 receiver 均可收到，不需要声明任何权限。权限检查只存在于 `WifiManager` 等 API 调用路径上：正常取 WiFi 信息要 `ACCESS_WIFI_STATE`，取位置要 `ACCESS_FINE_LOCATION`/`ACCESS_COARSE_LOCATION`；而广播投递路径没有做同样的权限校验与脱敏。
- Android 6.0+ 起 `WifiManager` API 不再返回真实 MAC（恒为 `02:00:00:00:00:00`），但原文在多硬件、多版本设备上实测：即使 `NETWORK_STATE_CHANGED_ACTION` 里没有真实 MAC，`WIFI_P2P_THIS_DEVICE_CHANGED_ACTION` 里依然带出真实 MAC；部分厂商分支（如 FireOS）同样暴露。
- 危害：① MAC 与硬件绑定、不随 MAC 随机化改变，可唯一标识并长期追踪设备；② SSID + BSSID 可用于查公开的 BSSID 位置数据库（war-driving 众包数据），反推用户物理位置；③ 本地 IP、网关、DNS 等内网信息可供恶意软件在本地 WiFi 网络内进一步探测甚至攻击。
- 修复方式未公开细节；Android P / 9 修复，旧版本不做修补。

## 触发条件

- 设备为 Android P / 9 之前的版本（所有版本及厂商分支均受影响）。
- 设备已连接 WiFi（连上网络或网络状态变化时，广播中带 SSID/BSSID/内网信息）。
- 攻击者能在设备上安装并运行应用（无需任何权限，动态注册 receiver 即可）。

## 利用步骤

1. 在应用（恶意或探测用）里创建 `BroadcastReceiver`，用 `IntentFilter` 注册 `android.net.wifi.WifiManager.NETWORK_STATE_CHANGED_ACTION` 和 `android.net.wifi.p2p.WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION`。
2. 等待设备连上 WiFi（或网络状态变化），`onReceive` 收到 Intent。
3. 从 `STATE_CHANGE` 的 extras 解析 `NetworkInfo`/`WifiInfo`/`LinkProperties`：SSID、BSSID、本地 IP（LinkAddresses）、网关（Routes）、DNS（DnsAddresses）；从 `THIS_DEVICE_CHANGED` 的 extras 取 `WifiP2pDevice.deviceAddress` 得真实 MAC。
4. 拿 MAC 做设备唯一标识/追踪；SSID+BSSID 查位置数据库定位；内网信息用于局域网侦察。

## PoC

原文样例代码（监听两个广播）：

```java
public class MainActivity extends Activity {
    @Override
    public void onCreate(Bundle state) {
        IntentFilter filter = new IntentFilter();
        filter.addAction(
            android.net.wifi.WifiManager.NETWORK_STATE_CHANGED_ACTION);
        filter.addAction(
            android.net.wifi.p2p.WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION);
        registerReceiver(receiver, filter);
    }

    BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            Log.d(intent.toString());   // 解析 SSID/BSSID/MAC/本地 IP/DNS
            ....
        }
    };
}
```

原文复现观察（Android 7.0 实机）：用普通应用经 API 取 MAC 得到假值 `02:00:00:00:00:00`（IMEI/Android ID 也被屏蔽）；但广播监视器里 `android.net.wifi.STATE_CHANGE` 明文明示：

```text
networkInfo: ... state: CONNECTED
extra: "9902431943"
WifiInfo: SSID: 9902431943, BSSID: 74:da:38:2b:23:a8
linkProperties: InterfaceName: wlan0
  LinkAddresses: [192.168.1.10/24]
  Routes: [192.168.1.0/24 -> 0.0.0.0/0 -> 192.168.1.1]
  DnsAddresses: [10.0.100.10]
bssid: 74:da:38:2b:23:a8
android.net.wifi.WIFI_STATE_CHANGED
```

普通用户复现：安装开源的广播监视器应用（Internal Broadcasts Monitor 类工具），点 Start，即可在列表中看到 `android.net.wifi.STATE_CHANGE` 与 `android.net.wifi.p2p.THIS_DEVICE_CHANGED` 及其携带的字段。

## 变体与关联

- 变体：相邻的 `android.net.wifi.RSSI_CHANGED`（频率、RSSI）、`android.net.wifi.supplicant.STATE_CHANGE`、`android.net.wifi.WIFI_STATE_CHANGED` 等广播可辅助判断 WiFi 状态、信道与信号强度。
- 关联：应用层广播漏洞是另一类问题，如 [[mobile-android-broadcast-query-receivers-explicit-send-data-leak]]（应用自己枚举接收器并显式广播敏感数据给第三方）；本卡是操作系统自己把敏感数据放进隐式广播。
- 边界：Android P / 9 起修复；Android 8.0+ 对清单静态注册隐式广播有限制，但动态注册仍可接收，原文测试横跨多版本均确认该行为。

## 检测与防御

- 检测：审计应用是否注册 `NETWORK_STATE_CHANGED_ACTION` / `WIFI_P2P_THIS_DEVICE_CHANGED_ACTION` 等系统 WiFi 广播并读取 SSID/BSSID/MAC 后外传（尤其是未申请 WiFi/定位权限的应用）。
- 防御：升级到 Android P / 9+；旧版本由厂商/OEM 自行脱敏 backport；敏感环境使用受控 MDM 设备；不要在停止支持的旧设备上处理高价值凭据。
