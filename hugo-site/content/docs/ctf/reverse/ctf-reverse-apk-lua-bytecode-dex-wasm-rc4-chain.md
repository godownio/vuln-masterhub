---
id: ctf-reverse-apk-lua-bytecode-dex-wasm-rc4-chain
title: APK 多层加载链：Lua 5.3 字节码解出 hex dex → 反射改 key → native 加载 wasm 实现 RC4
type: scenario
domain: ctf
path: ctf/reverse
technique: lua-bytecode-hex-dex-reflection-wasm-rc4-chain
tags:
- ctf
- reverse
- apk
- lua
- bytecode
- dex
- wasm
- rc4
- jni
- multi-stage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:23:33+08:00'
  notes: 已对照原文与图 18-24 核对：libluasat 执行 R.raw.load 的 Lua test() 用 InMemoryDexClassLoader 加载 hex dex、StringHooker.hookMainActivityKey 反射将 MainActivity.key 设为 digitalchina、wasm 中 256 字节 S 盒 KSA/PRGA 为 RC4、CyberChef 用 digitalchina 解 8ea99ef8... 得 4e574fa93be5e847453f6871115e2c08，均与原文一致；与 lua53 字节码 xor、runtime dex 等卡链路不同，独立成立。
url: /docs/ctf/reverse/ctf-reverse-apk-lua-bytecode-dex-wasm-rc4-chain/
draft: false
kb_aliases:
- WASMSAW
- Lua 字节码加载 dex
- InMemoryDexClassLoader hex dex
- wasm 实现 RC4 逆向
- assets lib_wasm.wasm
- 多层 APK 逆向
---

## 一句话结论

题目把校验拆成四层：`MainActivity` 加载 `libluasat` 并执行 `R.raw.load`（Lua 5.3 字节码）；Lua 里把一段十六进制串还原成 dex，用 `InMemoryDexClassLoader` 加载；dex 中的 `StringHooker` 通过反射把 `MainActivity.key` 改成 `"digitalchina"`；点击校验时 native 层加载 `assets/lib_wasm.wasm`，由 wasm 内实现的 RC4 用该 key 解密硬编码密文——逐层还原出 key 与密文后用 CyberChef/脚本做 RC4，即得 `flag{4e574fa93be5e847453f6871115e2c08}`。

## 原理

- **第一层 Lua 字节码**：`MainActivity` 的 `<clinit>` 加载 `libluasat`，`openRawResource(R.raw.load)` 后调用 Lua 全局 `test()`。用 Lua 反编译工具（unluac/IDE 的 Lua 视图）可见 `test()` 里用 `luajava.bindClass("java.nio.ByteBuffer")`、`dalvik.system.InMemoryDexClassLoader`、`java.lang.reflect.Array` 等，把常量十六进制 `6465780a...`（`dex\n` 头）逐字节写入 byte[]。
- **第二层 dex**：`InMemoryDexClassLoader` 实例化并 `loadClass` 后，dex 中 `StringHooker.hookMainActivityKey` 通过反射 `MainActivity.class.getDeclaredField("key")` + `setAccessible(true)` + `set(obj,"digitalchina")` 篡改主程序字段——key 并不出现在 Java/native 常量里，静态搜索 `digitalchina` 只能命中 dex。
- **第三层 native→wasm**：确认点击后 `compareBase64` 调 native，native 侧加载 `assets/lib_wasm.wasm` 并调用导出函数；反编译 wasm 可见 RC4 的标准结构：256 字节 S 盒初始化循环（`b[0]=c; b[7][0]=c+7; ... c=c+8` 的递减填充）、KSA 交换、PRGA 取 `S[S[i]+S[j]]` 与数据异或（`j[0] = j[0] ^ a[...]`）。
- **第四层密文**：hex `8ea99ef8...` 作为 RC4 密文；key 为反射写入的 `"digitalchina"`，RC4 解密得到 `4e574fa93be5e847453f6871115e2c08`，套 `flag{}` 提交。
- **为什么这样设计/为何可逆**：层与层之间是"数据+反射+引擎调用"的组合，没有真正的密码学绑定——每层只是把下一层的数据/密钥换了个载体。逆向时按调用链逐层 dump（Lua 常量、dex 字节码、wasm 导出与内存、密文）即可完全还原。

## 触发条件

- APK 集成 Lua 引擎（luajava/libluasat）并执行 `raw/assets` 中的字节码。
- 字节码内以 hex/base64 携带 dex，运行时动态加载（InMemoryDexClassLoader/DexClassLoader）。
- 动态 dex 通过反射修改宿主字段作为后续校验 key。
- native 侧加载 wasm（wasm3/wasmer 等）执行核心算法。

## 利用步骤

1. 反编译 APK，看到 `System.loadLibrary("luasat")` 与 `openRawResource(R.raw.load)`，定位 Lua 字节码文件。
2. 用 unluac 或 Lua 反编译工具打开 `load.lua`，提取内嵌的十六进制 dex 串并还原为 `.dex`。
3. jadx 反编译该 dex：找到 `StringHooker`，确认反射把 `MainActivity.key` 设为 `"digitalchina"`。
4. 逆向 native `compareBase64`：确认加载 `assets/lib_wasm.wasm`；用 wasm 反编译（wasm2wat/wasm-decompile）分析导出函数，识别 RC4 初始化/PRGA 与密文常量。
5. 用 `digitalchina` 作 key 对密文 hex 做 RC4 解密（CyberChef RC4 或脚本），得 flag 主体。

## PoC

```text
# 1) Lua 字节码中的 hex 串 → dex
6465780a3033350000000000...  → 写出 load.dex

# 2) dex 反射改 key（jadx 视图）
hookMainActivityKey: MainActivity.class.getDeclaredField("key").set(obj, "digitalchina")

# 3) wasm 内 RC4（伪代码）
S[i]=i; j=(j+S[i]+T[i])&255; swap; out[k]=in[k]^S[(S[i]+S[j])&255]
```

```python
from Crypto.Cipher import ARC4

ct = bytes.fromhex("8ea99ef8bffabdc8f6e480c49572a7e394fd425eec95fffd0fdf1fee6e87c6750")
pt = ARC4.new(b"digitalchina").decrypt(ct)
print("flag{" + pt.decode() + "}")   # flag{4e574fa93be5e847453f6871115e2c08}
```

## 变体与关联

- 载体变体：Lua 字节码换成 LuaJIT、QuickJS、Python 脚本；动态 dex 换成 `DexClassLoader`/`PathClassLoader`、assets 加固（naga→dex magic 修复见 [[mobile-android-assets-dex-magic-naga-repatch-cache-dump]]）。
- 算法变体：wasm 内可实现 RC4、AES、自定义 S 盒流密码；识别特征是 S 盒 256 字节初始化 + 交换/异或循环。
- 关联：Lua 5.3 字节码本身的解密/反编译见 [[ctf-reverse-lua53-bytecode-xor-rc4]]；APK 文件内容 RC4 外传的 V8 案例见 [[ctf-reverse-apk-v8-jsengine-registered-rsa-modulus-decrypt]]。
- 局限：多层链条中任一层被加固（wasm 被加密、dex 被 VMP）时需先脱壳；本案 wasm 导出直接可读。

## 检测与防御

- 检测（逆向分析）：APK 含 Lua 引擎 + raw/assets 字节码、运行时 hex→dex 动态加载、反射修改宿主字段、native 加载 wasm 文件，均为高可疑组合。
- 防御（应用加固）：不要把密钥/算法分散到可 dump 的脚本与 wasm；核心校验放服务端；对动态 dex 加载与反射字段改写做运行时检测；wasm 模块加密并校验完整性。
