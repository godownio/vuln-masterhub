---
id: code-analysis-reverse-unity-il2cpp-frida-bridge-hook-args
title: frida-il2cpp-bridge 动态取参：hook AESEncrypt 读 password/iv、hook System.String.Equals 取密文、再 invoke AESDecrypt 还原明文
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: il2cpp-frida-bridge-method-hook-args
tags:
- reverse
- unity
- il2cpp
- frida
- hook
- android
- ctf
- aes
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1036
  verified_at: '2026-12-10T08:59:56+08:00'
  notes: 已对照原文并抽核图22/23核对：hook Check.AESEncrypt 取 password/iv、hook System.String.Equals 取密文、UTF8Encoding.GetBytes+invoke AESDecrypt 的三段脚本与原文一致；图22 输出密文 w0ZyUZAHhn16/...、图23 输出 flag{...}；与 setupmethods 卡（手写 Interceptor+结构体偏移）为 bridge 高层 API 不同路线，独立成卡成立；未验证：未在设备上运行脚本
url: /docs/code-analysis/reverse/code-analysis-reverse-unity-il2cpp-frida-bridge-hook-args/
draft: false
kb_aliases:
- frida-il2cpp-bridge
- Il2Cpp.perform
- il2cpp 方法 hook 取参
- System.String.Equals hook
- invoke AESDecrypt
- baby unity3d 动态
---

## 一句话结论

在 Unity IL2CPP 应用里，用 `frida-il2cpp-bridge` 的高层 API 可以按 `程序集.类.方法` 直接定位 il2cpp 方法并替换实现：hook `Check.AESEncrypt` 打印三个参数即可拿到 password/iv，hook `System.String.Equals` 在比较时拿到 flag 密文，再用 `method('AESDecrypt').invoke(text, password, iv)` 在进程内调用解密函数还原明文——不需要完全恢复静态符号，也不用手写 Native 偏移与结构体。

## 原理

- **bridge 的 DOM 模型**：`frida-il2cpp-bridge` 在运行时解析 il2cpp 元数据，暴露 `Il2Cpp.domain.assembly("Assembly-CSharp").image`、`image.class('Check')`、`.method('AESEncrypt')` 等对象；名称来自 `global-metadata.dat`，因此即使 metadata 被加密、静态工具失效，运行时依然可用（只要游戏自己完成了加载/解密）。
- **替换实现取参**：`method(...).implementation = function(){...}` 用 JS 替换原方法实现；托管参数以 `arguments[0..n]` 传入（`Il2Cpp.String` 等包装对象）。在替换实现里打印参数后调用 `this.method('AESEncrypt').invoke(...)` 转发原实现，避免断链。
- **hook 通用方法拿另一侧数据**：校验逻辑常写成“对输入做 AESEncrypt 后与密文比较”。hook `System.String.Equals`（`Il2Cpp.corlib.class("System.String").method('Equals')`）即可在比较发生时同时看到明文侧与密文侧字符串（样本中即拿到 base64 密文）。
- **在进程内调用托管方法**：`Il2Cpp.string(str)` 构造 il2cpp 字符串，`Il2Cpp.corlib.class("System.Text.UTF8Encoding").new().method('GetBytes', 1).invoke(...)` 得到字节数组参数，随后 `assembly.class('Check').method('AESDecrypt').invoke(text, password, iv)` 直接执行目标程序自己的解密逻辑，输出明文/flag。
- **为什么有效**：bridge 把“找函数地址、准备 IoC/元数据环境、按 ABI 传参”都封装在运行时完成；对比手写 Interceptor.attach + 结构体偏移（见关联卡），高层 API 更适合快速验证与提取参数、复算结果。
- **边界**：依赖类/方法名可见（重名/混淆时需先恢复符号或按字符串/调用关系定位）；重载方法需指定签名/参数个数；`invoke` 的返回类型与参数类型必须与托管签名匹配；反 Frida/反调试会阻断。

## 触发条件

- 目标为 Unity IL2CPP 应用（Android 等），能注入 Frida（frida-server 或 frida-gadget 重打包）。
- 应用运行时 il2cpp 元数据可用（即使磁盘上的 `global-metadata.dat` 加密，运行时加载后仍可被 bridge 解析）。
- 知道或能猜出关键类/方法名（如 `Check.AESEncrypt`/`AESDecrypt`），或先 hook 通用方法（`System.String.Equals`、加解密 API）做探测。
- frida-il2cpp-bridge 版本与目标 Unity/il2cpp 版本兼容；目标未启用会阻断注入的强反调试。

## 利用步骤

1. 设备/模拟器启动 frida-server，`frida -U -f <包名> -l hook.js` 注入；脚本 `import "frida-il2cpp-bridge"`。
2. `Il2Cpp.perform(() => { ... })` 内取 `Il2Cpp.domain.assembly("Assembly-CSharp").image`。
3. 替换 `Check.AESEncrypt` 实现：打印 `arguments[0]`（输入文本）、`arguments[1]`（password）、`arguments[2]`（iv），调用原实现并返回，触发一次加密（输入任意）即可收集参数。
4. hook `System.String.Equals` 打印 `arguments[0]`、`arguments[1]`，在“加密结果 == 密文”比较时拿到密文。
5. 构造参数并 invoke 解密：`text = Il2Cpp.string('<密文>')`，password/iv 用 `UTF8Encoding.GetBytes` 转字节数组，调用 `Check.AESDecrypt`，控制台输出明文。
6. 用静态路线交叉验证（解密 metadata → Il2CppDumper → `CheckFlag` 的 TypeInfo/StringLiteral 取同样的 password/iv/密文）。

## PoC

```javascript
// 1) hook AESEncrypt 取 password/iv（并转发原实现）
import "frida-il2cpp-bridge";
Il2Cpp.perform(() => {
  const assembly = Il2Cpp.domain.assembly("Assembly-CSharp").image;
  assembly.class('Check').method('AESEncrypt').implementation = function () {
    console.log(arguments[0], arguments[1], arguments[2]);
    return this.method('AESEncrypt').invoke(arguments[0], arguments[1], arguments[2]);
  };
});
```

```javascript
// 2) hook System.String.Equals 取密文
Il2Cpp.perform(() => {
  const S = Il2Cpp.corlib.class("System.String");
  S.method('Equals').implementation = function () {
    console.log(`arg[0]: ${arguments[0]}  arg[1]: ${arguments[1]}`);
  };
});
```

```javascript
// 3) 用提取到的参数 invoke AESDecrypt 还原明文
Il2Cpp.perform(() => {
  const enc = Il2Cpp.corlib.class("System.Text.UTF8Encoding");
  const getBytes = (s) => enc.new().method('GetBytes', 1).invoke(Il2Cpp.string(s));
  const assembly = Il2Cpp.domain.assembly("Assembly-CSharp").image;
  const text = Il2Cpp.string('<从 Equals 拿到的密文>');
  const password = getBytes('<从 AESEncrypt 拿到的 password>');
  const iv = getBytes('<从 AESEncrypt 拿到的 iv>');
  console.log(assembly.class('Check').method('AESDecrypt').invoke(text, password, iv));
});
```

## 变体与关联

- 关联：[[code-analysis-reverse-unity-il2cpp-frida-setupmethods-symbol-recovery]] 是手写 `Interceptor.attach` + 结构体偏移的底层路线（用于符号失效时全量恢复方法名/地址）；本卡是 bridge 高层 API 的定向取参/调用路线，适合已知或已定位方法名时快速提取。
- 关联：[[code-analysis-reverse-unity-il2cpp-dumper-symbol-recovery]]（静态符号恢复）与 [[code-analysis-reverse-unity-il2cpp-encrypted-metadata-decrypt]]（metadata 解密）可提供类/方法名，两者与本卡常组合使用：静态定位 → 动态取参/复算。
- 变体：可 hook 任意加解密/签名/校验方法读参数；可 hook `il2cpp_class_get_methods`/bridge 的类枚举遍历方法；可用 `Il2Cpp.string` + `System.Convert.FromBase64String` 等构造更复杂的参数。
- 边界：方法名混淆时需先恢复元数据；重载需指定参数个数/类型；返回值类型不匹配会抛异常；强反调试/反 Frida 环境下需先解决注入。

## 检测与防御

- 检测（防护方）：进程内 Frida agent 线程/命名管道、`libil2cpp.so` 代码段 `mprotect`/inline hook、il2cpp 方法指针被替换；`System.String.Equals`、加解密方法被高频异常调用；`global-metadata.dat` 完整性校验异常。
- 防御：启用反调试/反 Frida 与代码段完整性校验；关键校验逻辑服务端化，客户端只持有不可逆摘要；对敏感字符串加密/延迟解密，降低直接 hook 取参收益。
- 分析方自律：仅在自有或授权应用上使用；动态脚本只在隔离设备运行。
