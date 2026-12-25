---
id: mobile-harmony-hap-native-sbox-xor-rotate-cipher-inverse
title: 鸿蒙 HAP 逆向：ArkTS 魔改凯撒 + libentry.so 自定义 S-box/XOR/循环左移 8 轮校验的倒序反解
type: scenario
domain: mobile
path: mobile/harmony
technique: harmony-hap-native-sbox-xor-rotate-cipher-inverse
tags:
- harmonyos
- hap
- arkts
- modules-abc
- napi
- libentry
- so
- ida
- sbox
- xor
- rotate
- reverse
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1118
  verified_at: '2026-12-13T04:52:18+08:00'
  notes: 已对照原文全文与20张图片核对：S-box(167*i+173)、key按(i+3)%len字节序打包入Sbox+64、8轮异或/查表/左移1位与IDA伪码一致；本地独立复跑PoC得中间串再凯撒-5/-7还原明文，与原文验证截图一致；无比赛名/来源字段
url: /docs/mobile/harmony/mobile-harmony-hap-native-sbox-xor-rotate-cipher-inverse/
draft: false
kb_aliases:
- HarmonyOS HAP 登录校验逆向
- abc-decompiler 反编译 modules.abc 定位 native 调用
- libentry.so check 逆向
- 自定义 S-box 密码校验逆运算
- S-box 查表 + 密钥 XOR + 循环移位加密逆向
---

## 一句话结论

HAP 包内的 `ets/modules.abc` 反编译后可看到登录页先对密码做魔改凯撒变换、再调用 `libentry.so` 的 native `check`；该 check 用「仿射式生成的 S-box 查表 + 由硬编码 key 轮转打包出的 8 个 DWORD 作异或密钥 + 40 字节整体循环左移」迭代 8 轮后与固定密文比较，按 `循环右移 → 逆 S-box → 异或` 从第 7 轮倒序执行即可还原密码。

## 原理

- HarmonyOS 应用的业务逻辑有两层可执行体：ArkTS 编译成的 `modules.abc` 字节码，以及 `libs/<abi>/` 下的 native `.so`（示例 `libentry.so` 仅 9 KB）。ArkTS 通过 `import testNapi from "@normalized:Y&&&libentry.so&"` 绑定 native 模块，反编译后的伪码里可直接看到 `testNapi.check(transform(password))` 这类调用点。
- `modules.abc` 反编译（如 ohos-decompiler 的 abc-decompiler / jadx-gui-dev-all）能看到入口 `Index` 类的事件回调：用户名与密码的来源、变换函数、native 校验调用都集中在同一方法里，native 调用的导出名就是 so 内 `napi_define_properties` 注册的函数名（`check`）。
- so 内 check 的调用序列（IDA 伪码）依次为：`napi_get_cb_info` 取参数 → `napi_get_value_string_utf8` 读入用户输入（40 字节缓冲）→ 用硬编码 key 初始化 256 字节 S-box → 轮加密 → 与目标数组逐字节比较，相等返回 200。
- 密码算法本身是三个可逆操作叠加，因此可逐轮求逆：
  1. S-box 初始化 `Sbox[i] = (167*i + 173) mod 256`。167 为奇数、与 256 互素，映射是单射且 256 个值覆盖全集，故 S-box 是一个置换（双射）——这是"逆 S-box 可以按值查下标还原"的前提；若生成式系数为偶或映射有碰撞，逆变换就不唯一，需另找办法。
  2. 密钥扩展：把 key 按 `key[(i+3)%len] | key[(i+2)%len]<<8 | key[(i+1)%len]<<16 | key[i%len]<<24` 打包成 8 个 32 位字，写在 S-box 之后的 32 字节（`*((uint32_t*)Sbox + i + 64)`）。小端机器上该 DWORD 的 4 个内存字节依次是 `key[i+3], key[i+2], key[i+1], key[i]`，异或时按字节作用于输入的前 8 字节（前 4 字节和 4~7 字节各异或同一 DWORD）。
  3. 轮函数（共 8 轮）：前 8 字节异或第 i 个密钥字 → 对 40 字节全部做 `Input[i] = Sbox[Input[i]]` → 40 字节整体循环左移 1 位。
- 因为每轮都对整个 40 字节循环移位，所谓"只处理前 8 字节"的 XOR 实际借助移位扩散到了所有位置；逆解时必须严格反过来：从第 7 轮开始，`循环右移 1 → 逆 S-box（遍历 S-box 找值等于当前字节的下标）→ 前 8 字节异或同一密钥字`，做完 8 轮后再对 ArkTS 层的魔改凯撒做减法还原（示例为大写 +5、小写 +7 的凯撒：反解时大写减 5、小写减 7）。

## 触发条件

- 拿到 `.hap` 安装包（本质是 zip，可直接解压）。
- 登录/注册等校验逻辑由 ArkTS 侧变换 + native so 两段拼成，且未使用高强度加固/反调试。
- so 内密码参数硬编码、算法由可逆的查表/异或/移位组合构成（非哈希类不可逆运算）。

## 利用步骤

1. `.hap` 改后缀或直接 unzip，得到 `ets/modules.abc`（部分应用还带 `sourceMaps.map`）、`libs/<abi>/libxxx.so`、`resources.index` 等。
2. 用 abc-decompiler 打开 `modules.abc`，从入口页对应类（如 `Index`）开始看点击回调：记录 ArkTS 侧对输入做的变换（示例为魔改凯撒）以及 import 的 native 模块与调用方法名。
3. 按应用 abi 把 `libs/x86_64/libentry.so` 之类拖入 IDA，通过导出表/字符串定位 `check`；从 `napi_get_value_string_utf8` 之后跟踪调用链，逐个识别密钥扩展、S-box 生成、轮函数三个子函数。
4. 在本地用 C/Python 复写加密流程，核对首轮中间值与 IDA 动态调试/静态推算一致后，写出逆流程：轮序 7→0，每轮右移、逆查表、异或；最后逆掉 ArkTS 层的凯撒。
5. 用官方模拟器（DevEco Studio）安装原 hap，输入还原出的用户名/密码验证。

## PoC

```python
def build_sbox():
    return [(167 * i + 173) % 256 for i in range(256)]

def key_schedule(key):
    n = len(key)
    # 小端内存语义：第 i 个密钥字 4 字节依次为 key[(i+3)%n], key[(i+2)%n], key[(i+1)%n], key[i%n]
    return [bytes([key[(i + 3) % n], key[(i + 2) % n], key[(i + 1) % n], key[i % n]])
            for i in range(8)]

def decrypt(enc, key):
    sbox = build_sbox()
    inv = [0] * 256
    for i, v in enumerate(sbox):          # S-box 是置换，建立值->下标反查表
        inv[v] = i
    ks = key_schedule(key)
    b = bytearray(enc)                    # 必须保持完整 40 字节，移位在整段上做
    for i in range(7, -1, -1):            # 加密轮序 0..7，解密倒序
        b = b[-1:] + b[:-1]               # 循环右移 1
        b = bytearray(inv[x] for x in b)  # 逆 S-box
        for j in range(8):                # 前 8 字节与第 i 个密钥字异或
            b[j] ^= ks[i][j % 4]
    return bytes(b)

enc = bytes.fromhex('f6b0a6369ab32bbf94541597' '9359bf504dbf0a59'
                    '06d79750d65954d7cf06' '5d201d5a22ee991fe118')  # so 内 40 字节目标数组
print(decrypt(enc, b'HelloSDS'))   # 得到 ArkTS 魔改凯撒(+5/+7)后的中间串，再按大写 -5、小写 -7 还原密码
```

（示例 key 为 so 中硬编码的 8 字节 ASCII。上述代码已在本地复跑：8 轮倒序逆运算输出可打印的中间串，再做凯撒减法即得与原 hap 校验一致的明文，轮序、右移方向、逆查表均与原文 C 实现一致。）

## 变体与关联

- 若 S-box 生成式非双射（系数为偶数等），要改为解方程/建表枚举而非简单反查。
- 若轮函数顺序改为「S-box → 异或 → 移位」等，逆序随之调整；核心原则是逐操作严格反演。
- 与仅数据段固定 XOR 的应用相比（见关联卡），本类做法的特点是先由 ArkTS 侧变换削弱输入，再由 native 自定义轮函数校验，需两层都逆。
- 同一 HAP 若同时带 `sourceMaps.map`，可直接还原源码树，省去 abc 反编译的阅读成本。

## 检测与防御

- 客户端校验逻辑（无论 ArkTS 还是 native）都可被静态还原；敏感校验（口令、授权、次数限制）必须放到服务端，客户端只做展示。
- so 中硬编码密钥/S-box 可被直接提取；可结合应用完整性校验、代码混淆、反调试提高分析成本，但不改变"客户端可逆"的本质。
- 检测侧：识别 HAP 内 `.abc` 与 native so 的组合、关注 `napi_get_value_string_utf8` 后紧跟查表/异或/移位循环的校验函数、以及可疑的仿射式常量（如 `167*i+173`）和整体缓冲区循环移位。
