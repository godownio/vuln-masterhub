---
id: mobile-android-xposed-rpc-reuse-app-crypto-signer-burp-plaintext
title: APP 白盒加密 + 请求体绑定签名：Xposed RPC 复用 APP 自身加解密与签名，双代理接入 Burp 明文改包
type: scenario
domain: mobile
path: mobile/android
technique: xposed-rpc-app-crypto-signer-burp-plaintext-interception
tags:
- android
- xposed
- rpc
- hook
- white-box
- sm4
- signature
- burp
- mitmproxy
- app-pentest
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1174
  verified_at: '2026-12-13T17:15:05+08:00'
  notes: 已对照原文全文及全部27张图片核对，Xposed 反射方法、NanoHTTPD RPC 与双代理解密改包重签流程、端口 8081/8080/8082 均与图文一致
url: /docs/mobile/android/mobile-android-xposed-rpc-reuse-app-crypto-signer-burp-plaintext/
draft: false
kb_aliases:
- Xposed RPC 加解密
- 白盒 SM4 请求体加密
- APP 签名重放绕过
- BurpGuard 双代理
- NanoHTTPD RPC
- 请求体签名 + 加密测试
---

## 一句话结论

当 APP 的请求体用白盒 SM4 等难以提取密钥的方案加密、且签名同时绑定完整 URL、MsgId 与密文 body 时，不必还原算法：用 Xposed 在 APP 进程内反射取得其 `encryptDataECB`/`decryptDataECB` 与 `generateAppSign` 方法，通过 NanoHTTPD 暴露本地 HTTP RPC，再由 mitmproxy 双层代理（客户端侧解密、Burp 上游侧重新加密并重签）把 Burp 变成可读写明文、改包后仍能通过服务端签名校验的工作台。

## 原理

- **为什么复用 APP 而不是逆算法**：白盒密码把密钥融进实现，静态分析可见算法结构但极难恢复密钥；而 APP 运行时自身必须能完成加解密与签名，因此最省力的路径是把 APP 当作“加密/签名 oracle”，在进程内调用其方法（RPC），而不是在外部重写算法。
- **签名的输入决定改包方式**：示例中 `MsgId` 是随机 UUID，`AppSign = generateAppSign(完整 URL, uuid, 完整请求体)`，请求体又是 `{"cTxt": 密文}`。三者强绑定：改 body 必须重新加密（密文变），密文变则 body 变、签名变，同时 URL 与 MsgId 也参与签名。所以正确顺序是“先改明文 → 用 APP 方法加密 → 用 APP 方法按新密文重算签名 → 发送”。
- **Xposed 侧**：`handleLoadPackage` 拿到目标包的 `classLoader`，`Class.forName("xxx.WbSM4Util$Companion", true, loader)` 反射内部类，`getDeclaredConstructor().newInstance()` 得到实例，遍历 `getDeclaredMethods()` 找到 `encryptDataECB`/`decryptDataECB` 并 `setAccessible(true)`；签名方法 `HeaderUtils.generateAppSign(String,String,String)` 用静态调用。再用 `NanoHTTPD` 在 APP 内启动 HTTP 服务（如 50000），暴露 `/encrypt`（入参 data、url，返回 cTxt、msgid、appsign）与 `/decrypt`（入参密文，返回明文）。
- **跨进程可达**：`adb forward tcp:50000 tcp:50000` 把模拟器/设备端口映射到主机，主机上的脚本即可调用 RPC。
- **双代理链路**：模拟器代理指向 BurpGuard 的 `ClientProxyHandler`（8081）；它把 APP 发出的含 `cTxt` 的请求调 `/decrypt` 换成明文，并加 `burp: 1` 标记；该请求进入 Burp（8080），测试人员在 Repeater 中任意改明文；Burp 上游代理指向 `BurpProxyHandler`（8082），它检测 `burp` 头后调 `/encrypt`（data=修改后的明文，url=请求 URL），把响应中的 `encryptData` 写回 body 的 `cTxt`，把 `msgid`/`appsign` 写回请求头，再发往服务端。
- **为什么成立**：服务端信任的是“合法密文 + 合法签名”，而攻击者通过 APP 自身代码生成这两者；加密与签名从“防篡改”退化为“测试者本地可调用的编解码函数”。只要签名不包含服务端不可预测且不可重放的要素，改包即可通过。

## 触发条件

- APP 对请求体做加密（AES/SM4/白盒实现等），且签名覆盖 URL、随机 MsgId 与完整请求体。
- 加密实现为 native/加固/白盒，直接提取密钥成本高；但方法可在运行时被反射调用。
- 测试设备可 root 并安装 Magisk + LSPosed，目标未检测 Xposed，或检测可绕过（文章环境为模拟器 + Magisk + LSPosed）。
- 已解决 HTTPS 证书绑定（文章称常规方式绕过）；可执行 `adb forward`。
- 具备 Burp + mitmproxy 双代理链路条件。

## 利用步骤

1. 抓包识别字段：示例为请求头 `MsgId`、`AppSign` 与 body 里的密文 `cTxt`；修改 `MsgId` 后服务端返回 401，确认存在请求签名。
2. 脱壳 + 反编译（加固可用算法助手 Plus + frida 脱壳脚本，或请人脱壳；用 Jadx 打开），按字段名 `cTxt`、`appSign` 搜索，定位加密调用（如 `WbSM4Util.encryptECB(...)`）、解密方法与 `HeaderUtils.generateAppSign(url, uuid, requestBody)`。
3. 编写 Xposed 模块：`handleLoadPackage` 中反射获得目标类与方法并保存；启动 NanoHTTPD，实现 `/encrypt` 与 `/decrypt`，在 `/encrypt` 内先调用加密方法，再用同一 uuid 与密文 body 调签名方法，一并返回。
4. 安装模块并在 LSPosed 中勾选目标 APP；`adb forward tcp:50000 tcp:50000`；用 curl/Reqable 调 `/decrypt`、`/encrypt`，确认结果与原 APP 流量一致。
5. 部署 BurpGuard（mitmproxy addons）：`ClientProxyHandler` 监听 8081 负责解密与打 `burp` 标记，`BurpProxyHandler` 监听 8082 负责重新加密与重签。
6. 模拟器代理设为 8081，Burp 监听 8080，Burp 的 upstream proxy 设为 127.0.0.1:8082；实际链路为 APP → 8081（解密）→ Burp 8080（改包）→ 8082（加密+重签）→ 服务端。
7. 在 Burp Repeater 修改明文（如参数加单引号测试注入）并发送，观察服务端返回 200，确认签名与加密均被正确重建。

## PoC

Xposed + RPC 模块骨架（脱敏）：

```java
public class Hooker implements IXposedHookLoadPackage {
    private HTTPServer httpServer = new HTTPServer(50000);

    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpp) throws Throwable {
        Class<?> clazz = Class.forName("xxx.WbSM4Util$Companion", true, lpp.classLoader);
        Object companion = clazz.getDeclaredConstructor().newInstance();
        Method enc = null, dec = null;
        for (Method m : clazz.getDeclaredMethods()) {
            if (m.getName().equals("encryptDataECB")) { m.setAccessible(true); enc = m; }
            if (m.getName().equals("decryptDataECB")) { m.setAccessible(true); dec = m; }
        }
        // 保存 companion/enc/dec 与 classLoader，供 HTTP 服务反射调用
        httpServer.start(NanoHTTPD.SOCKET_READ_TIMEOUT, false);
    }
}
```

```json
// POST http://127.0.0.1:50000/decrypt
{"data": "<Base64 密文>"}
// => {"decryptData": "{\"taps\":\"3\",\"bj\":\"1\",\"userId\":\"102538\"}"}

// POST http://127.0.0.1:50000/encrypt
{"data": "<修改后的明文>", "url": "https://host/api/quote/mi/zdfb"}
// => {"msgid":"<uuid>","appsign":"<重算签名>","encryptData":"<新密文>"}
```

BurpGuard 关键逻辑（mitmproxy addon）：

```python
# ClientProxyHandler.request（APP 侧，8081）：解密并标记
if req.method == "POST" and "\"cTxt\"" in req.text:
    result = client.post("http://127.0.0.1:50000/decrypt", json={"data": req.json()["cTxt"]}).json()
    req.text = result["decryptData"]
    req.headers["burp"] = "1"

# BurpProxyHandler.request（Burp 上游侧，8082）：加密并重签
if req.headers.get("burp"):
    result = client.post("http://127.0.0.1:50000/encrypt", json={"data": req.text, "url": req.url}).json()
    req.text = json.dumps({"cTxt": result["encryptData"]}, separators=(',', ':'))
    req.headers["msgid"] = result["msgid"]
    req.headers["appsign"] = result["appsign"]
```

```text
adb forward tcp:50000 tcp:50000
代理链：APP -> 8081(解密) -> Burp 8080(改明文) -> 8082(加密+重签) -> 服务端
```

## 变体与关联

- 关联：[[mobile-android-sm2-sm4-sm3-native-key-patch-fixed-traffic-decrypt]] 走“native 密钥 patch + 本地算法复现”的直接解密路线，适合密钥可提取的场景；本卡在密钥不可提取（白盒/加固）时改为运行时 RPC 复用，二者互补。
- 关联：[[mobile-android-reflection-master-xposed-dex-dump]]（Xposed/反射大师脱壳取 dex，是定位加密方法的前置步骤）。
- 变体：RPC 载体可换成 Frida（`rpc.exports`）或 unidbg 直接模拟执行 native 函数；检测 Xposed 时可换 Frida 并过检测，反之亦然。
- 变体：Burp 扩展（Montoya API）替代 mitmproxy 双代理；mitmproxy 单实例用 upstream 模式；也可直接写脚本在解密后改包重放。
- 变体：若签名只覆盖固定字段或可预测 nonce，可直接 hook 签名函数返回固定值；若加密为普通 AES/SM4 且密钥可提取，优先本地实现，无需 RPC。
- 边界：签名包含服务端时间戳/nonce 且强防重放、APP 具备无法绕过的 Xposed/Frida 检测、证书绑定未绕过、RPC 端口不可达时链路受阻。

## 检测与防御

- 服务端：加入时间戳 + 一次性 nonce + 请求体哈希的强防重放；关键字段做服务端二次校验与业务风控，不把签名当唯一安全边界。
- APP 侧：加固、反调试、Root/Xposed/Frida 检测、白盒密码只能提高成本；敏感接口改用服务端可信执行环境或设备绑定密钥。
- 检测：同一账号短时间内大量仅差少量参数的请求、相同 MsgId/UUID 重复出现、来自代理/模拟器的流量特征、异常设备指纹变化。
- 测试侧注意：RPC 服务与双代理仅用于授权测试环境，避免在真实用户设备上暴露 50000 端口。
