---
id: ctf-reverse-apk-encrypted-lua-loadbuffer-unluac-modified-xtea
title: APK 内加密 Lua 的提取与逆推：libluajava 的 luaL_loadbuffer 取解密字节码、unluac 反编译、复现魔改 XTEA 校验
type: scenario
domain: ctf
path: ctf/reverse
technique: apk-encrypted-lua-loadbuffer-unluac-modified-xtea
tags:
- reverse
- android
- apk
- lua
- bytecode
- unluac
- luaL_loadbuffer
- xtea
- xor
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1134
  verified_at: '2026-12-13T08:35:42+08:00'
  notes: 已对照原文与全部4张图片(03.bin实为PNG已读)核对：图01解包目录、图02 assets下init/main/pz/root.lua密文、图03 luaL_loadbufferx中首字节27且次字节非76时解密循环(v10+=size, key=-2139062143乘加移位)与卡片Python PoC一致、图04 CyberChef还原7a5e-55e45-1671e-df3b7-cd7a1-6f1e-27fc；Lua侧aijusbndbv魔改XTEA细节核验：delta表达式求值确为2161537835、轮数-11+45+4=38、末尾r2^14/r3^17、asjdhnbvcvvaas大端打包，C解密脚本与原文exp一致。标题别名正文经扫描无/金秋/ezAndroid等赛事名(仅staging notes)，无source字段，未设affected_versions(lua53为字节码版本非受影响组件)。dedup候选(RC4派生XTEA、lua53 XOR RC4、Java魔改XTEA轮号xor等)均为related不同链。
url: /docs/ctf/reverse/ctf-reverse-apk-encrypted-lua-loadbuffer-unluac-modified-xtea/
draft: false
kb_aliases:
- Android 加载加密 Lua
- luaL_loadbuffer 取明文脚本
- libluajava 解密点
- unluac 反编译
- 魔改 XTEA 逆向
- Lua 字节码提取
---

## 一句话结论

Android 应用把 Lua 脚本加密后放在 assets、运行时由 native 层解密再交给 `luaL_loadbuffer` 时，逆向入口是 so 中的 `luaL_loadbuffer`：其第二个参数就是解密后的 Lua 字节码（第三个参数为长度），可在调用点断点 dump，或直接逆出上层解密例程本地还原；解出的内容以 `\x1bLua` 开头，用 unluac/luadec 还原源码后，再按 Lua 里实现的魔改 XTEA（改 delta、改轮数、末尾 XOR 常数、大端字序）写解密脚本即可得到校验值。

## 原理

- **Lua 脚本加载点固定**：`luaL_loadbuffer(L, buf, size, name)` 的 buf 是待执行字节码，Cocos2d-x 的 `cocos2dx_lua_loader`、AndroLua/LuaJava 等封装最终都调用它；加密脚本一定会在进入该函数前被解密，因此该函数的参数是明文的最可靠落点。
- **字节码头可校验**：Lua 5.3 字节码以 `1B 4C 75 61 53 00 ...`（`\x1bLua`）开头；若在 `luaL_loadbuffer` 处 dump 到的数据不是该头，说明前面还有一层编码/压缩，需要继续向上跟。
- **解密例程可静态复现**：若不方便动态 dump，可直接逆 so 中 `luaL_loadbuffer` 上层调用链的解密函数：本例按输入长度迭代生成 key（含魔改的乘加移位运算），对第 1 字节之后逐个 XOR，第 0 字节固定为 0x1B；把该算法用 Python 重写即可批量解出 assets 中的全部脚本。
- **unluac/luadec 还原源码**：Lua 5.3 字节码可由 unluac 或在线 luadec 还原为可读 Lua；若字节码版本被魔改（opcode 顺序、常量表加密），需要先修 unluac 的版本表或换对应工具。
- **魔改 XTEA 的识别与逆推**：还原出的 Lua 中典型结构是 `v0/v1` 两字、`delta` 常数、固定轮数、`(v<<4 ^ v>>5) + ...` 的 TEA 家族运算；本例 `delta=2161537835`、38 轮、结尾 `v0^14`/`v1^17`、按大端把字节打包成 32 位字，且轮数与密钥被 `load("return 114514+...")` 这类算术混淆隐藏，需要先求值这些表达式再写解密。
- **为什么成立**：Lua 解释器只能执行解密后的字节码，加解密与解释执行之间的边界就是 `luaL_loadbuffer`；XTEA 类对称分组算法在明文/密文/密钥结构已知后可直接逆运算。

## 触发条件

- APK 内含 Lua 运行时（`libluajava.so`/`libluasat.so`/Cocos2d-x）且 assets 中的 lua/luac 内容被加密或混淆。
- `luaL_loadbuffer` 可定位（符号未完全 strip 时直接搜；否则沿 `lua_load`/`lua_pcall` 调用点或字符串定位）。
- 可获得解密后的字节码（动态 dump 或静态复现解密算法），且字节码未被深度魔改到 unluac 无法识别。

## 分析步骤

1. 解包 APK，检查 `assets/` 下的 lua/luac 文件与 `lib/` 下的 Lua 运行时 so，确认脚本是否加密（文件头不是 `\x1bLua`、无可见 Lua 源码）。
2. 用 IDA 打开对应 so，定位 `luaL_loadbuffer`；在解密调用之后、`luaL_loadbuffer` 入口处下断点，记录第二个参数缓冲区（长度取第三个参数）。
3. 若无法动态调试：反编译 `luaL_loadbuffer` 的上层调用函数，还原解密循环（key 生成、XOR 范围、首字节固定值），用脚本离线解密 assets 文件。
4. 检查解密结果头部是否为 `1B 4C 75 61`，用 unluac 或在线 luadec 反编译成 Lua 源码。
5. 阅读还原后的校验逻辑：对 `load("return ...")` 形式的算术混淆求值，识别魔改 TEA 的参数（delta、轮数、收尾 XOR、字序与分组打包方式）。
6. 按加密逆过程写解密（注意先做末尾 XOR 逆运算、轮数从 sum=delta*rounds 反向迭代），把硬编码密文解为校验值/flag。

## PoC

```python
# 1) 复现 so 中的解密（示例：首字节 0x1B，其余按长度相关 key 逐字节 XOR）
def key(t):
    t1 = t
    t2 = (0xFFFFFFFF80808081 * t1) >> 32
    t3 = (t2 + t1) >> 7
    t4 = 1 if t2 + t1 < 0 else 0
    return (t + t3 + t4) & 0xFF

def decrypt(s):
    out = bytearray(len(s))
    out[0] = 27                      # Lua 5.3 字节码头 0x1B
    t = 0
    for i in range(1, len(s)):
        t += len(s)
        out[i] = s[i] ^ key(t)
    return bytes(out)

# 2) 还原后的 Lua 中是魔改 XTEA：delta=2161537835，38 轮，末尾 v0^14/v1^17，大端打包
```

```c
void decrypt(uint32_t *v, uint32_t *k) {
    uint32_t v0 = v[0] ^ 14, v1 = v[1] ^ 17, sum = 2161537835u * 38;
    uint32_t delta = 2161537835u;
    for (int i = 0; i < 38; i++) {
        v1 -= (k[sum >> 11 & 3] + sum) ^ (v0 + ((v0 >> 5) ^ (16 * v0)));
        v0 -= (k[sum & 3] + sum) ^ (v1 + ((v1 >> 5) ^ (16 * v1)));
        sum -= delta;
    }
    v[0] = v0; v[1] = v1;
}
```

## 变体与关联

- assets 中直接是明文 Lua 或标准 luac 时，省略解密步骤，直接改源码重打包或用 unluac 还原。
- 解密点换成 `luaL_loadstring`/`luaL_loadfile` 或 `lua_load` 时，处理方式相同：取 call 前的明文缓冲区。
- 若 Lua 字节码被魔改（自定义 opcode、常量表加密），需要先做字节码格式修复再 unluac。
- Lua 外的校验层可能是 RC4/AES/魔改 TEA 变体，识别分组与轮函数后按对称算法逆推即可。

## 检测与防御

- 移动端加固：对 Lua 脚本加密并剥离符号、去掉 `luaL_loadbuffer` 等易定位导出名，配合反调试；但解密后的明文必然出现在内存，无法阻止动态 dump。
- 关键校验放 native 并做完整性校验/混淆，避免把全部算法暴露在可反编译的 Lua 中。

## 参考手法

- 无
