---
id: mobile-android-ble-lock-aes-challenge-frida-autojs-unlock
title: 租房 App 蓝牙门锁协议逆向：Frida hook AESUtil 取共享密钥与挑战值，AutoJS GATT 脚本重实现 010101→02010501 握手实现一键开锁
type: scenario
domain: mobile
path: mobile/android
technique: ble-lock-aes-challenge-frida-gatt-replay
tags:
- android
- ble
- bluetooth
- frida
- autojs
- smart-lock
- iot
- aes
- challenge-response
- reverse-engineering
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1075
  verified_at: '2026-12-11T20:19:56+08:00'
  notes: 已对照原文与20张图片核对；UnLockManager.parseDataListener/AESUtil.Decrypt(str,AppConstant.bleKey)/02020100成功码、Frida hook Encrypt/Decrypt的固定首帧010101、挑战69b0bff7/9467aac0、应答02010501+substring(6,14)+全零、FEE7/36F5/36F6与CCCD、AutoJS补蓝牙权限与桌面快捷方式均一致；原文未给出App版本与AES具体模式/填充，卡片已注明以jadx源码为准、未设affected_versions；未在设备复现
url: /docs/mobile/android/mobile-android-ble-lock-aes-challenge-frida-autojs-unlock/
draft: false
kb_aliases:
- 蓝牙门锁破解
- BLE 智能锁协议逆向
- AutoJS 蓝牙开锁
- AESUtil.Decrypt hook
- 1257585083854117998988099584
- 02010501 挑战响应
- BluetoothLockUtils
---

## 一句话结论

当租房/公寓 App 通过 BLE 直连门锁、协议为“固定唤醒帧 + 锁下发动态挑战 + App 用共享 AES 密钥回显挑战片段”时，可用 jadx 从 UI 文案“开锁成功”定位 `UnLockManager` 的解锁回调，Frida hook `AESUtil.Decrypt/Encrypt` 直接打印出 `AppConstant.bleKey` 共享密钥与各阶段明文，再用 AutoJS（补蓝牙权限后重编译）在 GATT 层重实现同一挑战响应流程，即可脱离 App 一键开锁；若该密钥为产品级固定值或可被提取，则任何拿到密钥与门锁 MAC 的人都可开锁。

## 原理

- **定位协议入口**：App 的 BLE 解锁逻辑在 `com.kunshan.ble.lock.device.UnLockManager`：`parseDataListener()` 注册 `OnUnLockResultListener`，`onResult(str)` 中用 `AESUtil.Decrypt(str, AppConstant.bleKey)` 解密门锁返回数据，并按明文前缀分支：`02020100` 开锁成功、`02020101` 开锁失败、`01030101` token 无效；成功时回调 `unLockResultSuccess("开锁成功")`。从 UI 字符串“开锁成功”全局搜索即可反推到该处（注意区分第三方 SDK 与业务代码）。
- **密钥就在加解密调用里**：`AppConstant.bleKey` 作为 `AESUtil.Decrypt/Encrypt` 的第二个参数传入；Frida hook 这两个方法并打印实参，即可同时拿到共享密钥与每阶段明文（`str` 参数为待处理数据，`str2` 为密钥）。
- **协议流程（两发两收）**：
  1. App 发送 `AES(bleKey, "01010100000000000000000000000000")`（固定唤醒/握手帧，AESUtil 把十六进制字符串按字节处理）；
  2. 门锁返回加密数据，App 解密得到形如 `010204<8位挑战>0000000000000000` 的动态串；
  3. App 取解密串下标 6..14（即第 7~14 个十六进制字符、共 8 位=4 字节挑战），拼成 `"02010501" + 挑战8位 + "0000000000000000"`，AES 加密后发送；
  4. 门锁校验通过后返回解密为 `02020100...` 的加密数据，App 判定开锁成功。挑战值每次不同（如 `69b0bff7`、`9467aac0`），因此是挑战响应而非固定报文重放，必须持有密钥才能逐次应答。
- **GATT 参数**：服务 UUID `0000FEE7-...`，写特征 `000036F5-...`，读/通知特征 `000036F6-...`，并需写 CCCD `00002902-...` 开启 notify；门锁 MAC 地址从 App 绑定信息或扫描获得。
- **为什么能脱离 App 开锁**：协议安全性完全依赖“共享 AES 密钥 + 固定帧格式”，没有账号态/服务端在线校验参与每一帧；拿到密钥后可在任意具备 BLE 的 Android 设备上重实现 GATT 交互。
- **AutoJS 作为载体**：AutoJS6 的 Manifest 未申请蓝牙权限，需要重编译在 `AndroidManifest.xml` 加入 `BLUETOOTH/BLUETOOTH_ADMIN/BLUETOOTH_ADVERTISE/BLUETOOTH_CONNECT/BLUETOOTH_SCAN` 后安装；脚本用 `BluetoothAdapter/BluetoothGattCallback/getService/getCharacteristic/setCharacteristicNotification/writeCharacteristic` 完成收发，AES 加解密按 jadx 中 `AESUtil` 的实现用 JS 重写（模式/填充/编码以源码为准），并把脚本创建为桌面快捷方式实现一键开锁。
- **边界**：需要已绑定/已知门锁的 BLE MAC 与共享密钥（密钥可由本机 App 内存 hook 获得，或来自固件/云端泄露）；若门锁固件升级为每会话协商密钥、或协议要求云端签名/在线授权，本流程失效；不同门锁/App 版本的帧格式与特征 UUID 可能不同。

## 触发条件

- 目标 App 通过 BLE 直连智能门锁，Java 层存在 `AESUtil.Decrypt/Encrypt` 之类共享密钥加解密调用，密钥在代码/配置中可取。
- 攻击者能在已登录 App 的 Root/可调试设备上运行 Frida（或静态逆出密钥与 AES 实现）。
- 已知门锁 BLE MAC、服务/特征 UUID，手机蓝牙可直连门锁（无需云端在线）。
- 协议为“固定帧 + 动态挑战回显”的共享密钥模式，而非每会话协商/服务端签名。
- 有可改 Manifest 的 BLE 脚本宿主（如重编译 AutoJS6）或自写 GATT 客户端。

## 利用步骤

1. 提取 APK（可从已安装应用导出），jadx 打开，确认业务包与 `MyApplication`。
2. 全局搜索 UI 文案“开锁成功”，跟进业务代码（跳过第三方 SDK），定位 `UnLockManager.parseDataListener/onResult` 与 `AESUtil.Decrypt(str, AppConstant.bleKey)`。
3. Frida hook `unLockResultSuccess/onResult` 确认点击蓝牙开锁时命中；再 hook `AESUtil.Decrypt/Encrypt`，打印 `str` 与 `str2`，得到共享密钥与各阶段明文。
4. 归纳协议：固定首帧 `010101...`；挑战帧解密后取下标 6..14 的 8 位十六进制；应答帧 `02010501+挑战+全零`；成功码 `02020100`。
5. 用通用 BLE 调试 App 连门锁（服务 FEE7、写 36F5、通知 36F6），先写固定首帧密文，确认能收到门锁返回的密文，验证链路。
6. 重编译 AutoJS6（补蓝牙权限）并编写脚本：连接 GATT → 开 notify/写 CCCD → 收 `onCharacteristicChanged` → 解密挑战、拼应答、加密写回 → 成功回调；AES 实现按 `AESUtil` 源码用 JS 重写。
7. 将脚本创建桌面快捷方式，一键连接门锁完成开锁；测试后清理绑定与日志。

## PoC

Frida 提取密钥与协议明文（节选）：

```javascript
function Decrypt() {
    let AESUtil = Java.use("com.kunshan.ble.lock.utils.AESUtil");
    AESUtil["Decrypt"].implementation = function (str, str2) {
        console.log(`Decrypt str=${str}, key=${str2}`);
        let result = this["Decrypt"](str, str2);
        console.log(`result=${result}`);
        return result;
    };
}
```

抓到的关键明文序列（节选，挑战每次不同）：

```text
Encrypt str=01010100000000000000000000000000  -> 发送固定握手帧
Decrypt str=<门锁密文>  -> 01020469b0bff7000000000000000000   (挑战=69b0bff7)
Encrypt str=0201050169b0bff7000000000000000000  -> 发送应答
Decrypt str=<门锁密文>  -> 02020100000000000000000000000000   (成功)
```

AutoJS 应答逻辑（核心，AES 实现按目标 App 的 AESUtil 补齐）：

```javascript
onCharacteristicChanged: function (gatt, characteristic) {
    var hex = byteArrayToHexString(characteristic.getValue());
    var dec = decrypt(hex, key);                 // 按 AESUtil 源码实现的 JS 版
    var challenge = dec.substring(6, 14);        // 下标 6..13，共 8 位十六进制
    var plain = "02010501" + challenge + "0000000000000000";
    var enc = encrypt(plain, key);
    var service = gatt.getService(java.util.UUID.fromString(serviceUUID));
    var writeChar = service.getCharacteristic(java.util.UUID.fromString("000036F5-..."));
    writeChar.setValue(hexStringToByteArray(enc));
    gatt.writeCharacteristic(writeChar);
}
```

原文用该脚本成功开锁，并把脚本做成桌面快捷方式；本卡未在设备上复现。

## 变体与关联

- 载体变体：除 AutoJS 外，可用任意 BLE 调试/自动化 App、自写 Android GATT 客户端或 ESP32/nRF 等硬件模拟 GATT 交互。
- 协议变体：首帧明文、挑战切片下标、应答前缀（`02010501`）、成功码（`02020100`）随厂商固件不同，需按 hook 到的实际数据调整。
- 密钥来源变体：`AESUtil` 的密钥参数可能来自 `AppConstant`、本地配置或云端下发；若为每锁独立密钥，仍需先通过合法账号绑定获取，再离线重实现。
- 关联：[[mobile-android-apk-ble-native-modified-rc4-vin]]（BLE 特征值加密协议的静态逆向与解密）、[[iot-protocol-ble-android-hci-btsnoop-capture]]（BLE HCI/btsnoop 抓包）、[[web-generic-auth-iot-nfc-lock-predictable-signature-factory-mode]]（IoT 锁具签名可预测问题）。
- 边界：门锁采用安全配对/绑定、每会话随机密钥协商或云端在线校验时，本卡流程不成立。

## 检测与防御

- 厂商侧：BLE 协议不要仅依赖静态共享密钥；采用每会话密钥协商（如 ECDH）+ 挑战响应 + 云端授权绑定，密钥存 Android Keystore 并按设备/用户派生；对异常 GATT 客户端、重放/高频开锁做检测与告警。
- App 侧：避免在产品级常量中硬编码全局 BLE 密钥；对关键协议做完整性校验与混淆，但混淆不能替代密码学设计。
- 用户/物业侧：门锁绑定与开锁记录审计，发现非 App 客户端开锁行为告警；丢失/离职及时解绑并轮换密钥。
- 检测：同一门锁出现非官方 App 的 BLE 连接与写特征行为；开锁请求时序/报文与官方客户端不符；BLE 调试工具或 AutoJS 类脚本宿主在开锁时活跃。
