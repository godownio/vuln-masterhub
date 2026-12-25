---
id: iot-dlink-dwr932b-hardcoded-wps-enrollee-pin-28296607
title: D-Link DWR-932B 固件硬编码默认 WPS PIN 28296607：wifi_get_default_wps_pin 取 factory.ini 失败即回退常量，可借 WPS 推导 Wi-Fi PSK
type: scenario
domain: iot
path: iot
technique: dlink-dwr932b-hardcoded-wps-enrollee-pin
tags:
- iot
- router
- dlink
- wps
- wifi
- hardcoded-secret
- firmware
- credential
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1044
  verified_at: '2026-12-10T14:43:39+08:00'
  notes: 已对照原文与图14核对；enrollee_pin默认值28296607与回退链一致；WPS利用为文中未演示的标准后续步骤
url: /docs/iot/iot-dlink-dwr932b-hardcoded-wps-enrollee-pin-28296607/
draft: false
kb_aliases:
- DWR-932B WPS PIN
- 硬编码 WPS PIN
- enrollee_pin 28296607
- wifi_get_default_wps_pin
- WPS PIN 推到 PSK
---

## 一句话结论

D-Link DWR-932B 的 `/bin/appmgr` 在读取默认 WPS PIN 时，若 `/config/default/factory.ini` 中不存在 `enrollee_pin`，就回退到硬编码常量 `28296607`（再退回 `/etc/qrcfg/wifi.ini`）；知道固定 PIN 后，在 WPS PIN 模式下可完成 WPS 认证并让路由器下发 Wi-Fi 凭据，从而在无线覆盖范围内接入设备网络。

## 原理

- **硬编码回退链**：反编译 `wifi_get_default_wps_pin(dest)` 的逻辑是先用 `qcfg_file_gets("WPS","enrollee_pin","28296607",src,9,"/config/default/factory.ini")` 读取出厂配置文件；失败再用同一默认值读 `/etc/qrcfg/wifi.ini`；最终 `strcpy(dest, src)`。也就是说出厂配置缺失或未写入该键时，WPS PIN 永远是 `28296607`。
- **WPS PIN 的协议含义**：WPS（Wi-Fi Protected Setup）PIN 模式中， enrollee（路由器）用 PIN 与 registrar 完成认证，成功后 registrar 可取得 AP 的 WPA/WPA2 PSK（或让 AP 自行加入）。PIN 是 8 位数字，其中最后一位是校验位，前 7 位才是有效秘密；PIN 泄露等于网络口令泄露。
- **为什么可离线利用**：攻击者不需要先接触设备配置，只要在无线范围内：扫描到启用 WPS 的 SSID（默认 `QSoftAP` 系列），用 PIN `28296607` 走 WPS 外部注册器流程，即可让设备交出 PSK 或直接加入网络。
- **边界**：原文只做静态确认（硬编码 PIN 在二进制中），未实际跑 WPS 攻击；若固件版本改写了 factory.ini 或 WPS 被关闭，则需重新核对。WPS PIN 攻击的具体实现可用 reaver 等工具，但对不同芯片实现可能需 pixie dust 等变体。

## 触发条件

- 目标设备 WPS 处于启用状态（多数出厂默认开启）。
- 攻击者在目标无线信号覆盖范围内。
- 设备 WPS PIN 未被写入 factory.ini/被用户修改（默认回退到 28296607）。

## 利用步骤

1. 固件确认：解包 rootfs，对 `bin/appmgr` 搜索 `enrollee_pin`、`28296607`、`wifi_get_default_wps_pin`，确认回退逻辑与默认 PIN。
2. 无线发现：用 `wash -i <iface>` 扫描开启 WPS 的 AP，记录目标 BSSID/SSID（如 `QSoftAP`）。
3. WPS 连接：`reaver -i <iface> -b <BSSID> -p 28296607 -vv`（或先 `-K 1` 尝试 pixie dust）；成功后可取得 PSK。
4. 用取得的 PSK 连接目标 Wi-Fi；若同时存在默认管理员 admin/admin，可继续登录管理面。
5. 授权评估中记录 BSSID、PIN 与成功连接证据；测试后恢复。

## PoC

原文为反编译证据，无动态 PoC。核心逻辑（反编译示意）：

```c
char *__fastcall wifi_get_default_wps_pin(char *dest) {
    _DWORD src[2];
    char v4;
    src[0] = 0; src[1] = 0; v4 = 0;
    if (access("/config/default/factory.ini", 0)
        || (qcfg_file_gets("WPS", "enrollee_pin", "28296607", src, 9,
                           "/config/default/factory.ini"), !(char)src[0]))
        qcfg_file_gets("WPS", "enrollee_pin", "28296607", src, 9,
                       "/etc/qrcfg/wifi.ini");
    return strcpy(dest, src);
}
```

WPS 尝试骨架（需对应网卡与驱动）：

```bash
wash -i wlan0mon                     # 找开启 WPS 的目标
reaver -i wlan0mon -b <BSSID> -p 28296607 -vv
```

## 变体与关联

- 与固件默认 Wi-Fi PSK（SSID QSoftAP / 1234567890）互为补充：一个从 WPS 侧拿 PSK，一个直接从配置读出 PSK；两者都指向设备无线接入面。
- 与 [[iot-firmware-boa-pin-command-injection]] 不同：后者是 WPS `pin` 参数命令注入（Web 层漏洞），本卡是 WPS 协议本身因固定 PIN 被攻破。
- 变体：路由器固件中 WPS PIN 常由 `enrollee_pin`、`wps_pin`、`pin` 等键写入 nvram/配置文件；审计时可全字符串搜索 8 位数字并核对是否为 PIN 语义。

## 检测与防御

- 检测：WPS 注册器/外部注册器流量（EAP-WSC）异常；设备 WPS 被频繁尝试；固件中硬编码 PIN 常量。
- 防御：关闭 WPS；若必须开启，使用随机化/出厂唯一的 PIN 并在配置文件中生成；限制 WPS 仅物理按键触发（PBC）；升级支持 WPS 锁定的固件。
