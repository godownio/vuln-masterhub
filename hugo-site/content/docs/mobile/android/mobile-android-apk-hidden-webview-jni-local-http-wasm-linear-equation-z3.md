---
id: mobile-android-apk-hidden-webview-jni-local-http-wasm-linear-equation-z3
title: Android 嵌套 WASM 校验逆向链：JNI 假 check_key 迷惑、隐藏 WebView 加载 JNI 本地 socket 返回的 XOR 加密 HTML（内嵌 WebAssembly），抽 wasm 经 wasm2c/IDA 定位 set_input_flag→4 字节组 XOR 一重加密→32 元线性方程组 z3 求解
type: scenario
domain: mobile
path: mobile/android
technique: apk-hidden-webview-jni-local-http-wasm-linear-equation-z3
tags:
- android
- apk
- jni
- reverse
- wasm
- webassembly
- wasm2c
- z3
- linear-equation
- webview
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1304
  verified_at: '2026-12-15T18:44:08+08:00'
  notes: 已对照原文（含全部 11 张图）核对：01 假 check_key（srand(0x32)+固定串 rand()%128 比对）、02 sayHello 的 byte_2D28[i]^0x66、03 段表无 init 节、04 init_proc 34291 字节 ^0x67 与 getaddrinfo(0,"8000")、05 accept/snprintf HTTP 200 text/html/send 循环、06 set_input_flag_len 存 1224、07 set_input_flag 存 1024+i、08 check_key 调 o 系列与 v3=ooooooo(1052..1055)、09 o 函数 else 分支 XOR 0x24/9/3/107 且 ^112、10 i32_load8_s 从 1053/1054... 读 v5..v36、11 线性方程组 45*v5+...+48*v36==359512 与 131*v5+... 均与卡片描述一致。原文标题/正文含赛事与平台名，已 grep 确认卡片标题/别名/正文/frontmatter 无这些字样，出处仅记于 staging notes。原文未标版本区间，未设 affected_versions 正确；无 CVE。无 sources 字段，domain=mobile 与 path=mobile/android 一致。dedup 复核与 dedup_review 一致：排除自身后 top 候选均为 Android APK/JNI 逆向 related（xtea、xxtea/aes、dlopen、unicorn、chacha20 等），非同链。
url: /docs/mobile/android/mobile-android-apk-hidden-webview-jni-local-http-wasm-linear-equation-z3/
draft: false
kb_aliases:
- Android 隐藏 WebView WASM 校验
- APK JNI 本地 HTTP 服务 WASM
- JNI XOR 解密 URL 与 HTML
- wasm 32 元线性方程组
- wasm2c IDA 逆向 线性方程组
---

## 一句话结论

Android 逆向题把校验藏在「隐藏 WebView + JNI 本地 HTTP 服务」后面：Java 层的 JNI `check_key` 是假校验（32 个 rand 值比对，实测不通过）；真正的逻辑在 `JNI_OnLoad → init_proc`：对 data 段 34291 字节 XOR 0x67 解出含 WebAssembly 的 HTML，并在 8000 端口起 socket 线程把该 HTML 返回给 WebView（URL 由 `sayHello` 对 0x2d28 的 21 字节 XOR 0x66 解出 `http://127.0.0.1:8000`）。把 HTML 里的 wasm 十六进制串 dump 成 `.bin` → `wasm2c` → `gcc -c` → IDA：`set_input_flag_len` 把长度存 `memory[1224]`、`set_input_flag` 把字符存 `memory[1024+i]`，`check_key` 先做 4 字节一组的 XOR 常量「一重加密」，再进入 32 元线性方程组（变量 v5..v36）→ 抄方程组用 z3 求中间串，再按位置 XOR 还原最终输入。

## 原理

- **Java 层是幌子**：manifest 只有 `com.example.assemgogogo.MainActivity`；layout 里 EditText/Button/TextView 全是 `android:visibility="invisible"`，只有 `WebView` 是 `visible`（390x733 占满）——看到的输入框和按钮其实是网页。`MainActivity` 里 `u = gogogoJNI.sayHello(); WebView.loadUrl(u); setJavaScriptEnabled(true);`；button 的 `gogogoJNI.check_key(...)` 返回 1 才 Congratulations，但 so 里该 JNI 只是个 srand(0x32)+写死字符串 `d584a68d...` 的 rand()%128 比对循环，是混淆视听的假校验。
- **URL 来自 JNI 的 XOR 字符串**：IDA 在 armeabi-v7 的 `libgogogo.so` 导出表找到 `sayHello`（F5 前先创建函数），它 `for (i=0;i!=21;++i) byteArr[i]=byte_2D28[i]^0x66;` 后 `NewStringUTF` → `http://127.0.0.1:8000`（IDC 脚本解）。
- **JNI_OnLoad 解 HTML 并起本地服务**：`JNI_OnLoad` 两层 call 到 `init_proc`：`v1=34291; while (v1) { --v1; *ByteArray++ ^= 0x67u; }` 解密 data 段（0x4004 起）→ HTML；`getaddrinfo(0,"8000",...)`、socket/bind/listen/accept 循环，`snprintf` 拼 `HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %ld\r\n\r\n%s` 后 `send`——WebView 加载的就是这份 HTML。
- **HTML + WebAssembly**：`WebAssembly.compile(new Uint8Array(\`00 61 73 6D ...\`.trim().split(/[\s\r\n]+/g).map(...)))`；JS `check_flag()`：长度必须 32，`instance.exports.set_input_flag_len(value.length)`，循环 `set_input_flag(value[ii].charCodeAt(), ii)`，`check_key()==1` 才 Congratulations。
- **wasm2c 进 IDA**：把 wasm 字节串写成 `data.bin`，`wasm2c.exe data.bin -o test.c`，`gcc -c test.c -o test.o`（只编译不链接，wasm 函数缺实现链接会报错），IDA 打开 .o。
- **wasm 内存布局与一重加密**：`set_input_flag_len(a1)` → `i32_store(&memory, 1224, a1)`；`set_input_flag(onechar, char_index)` → `i32_store8(&memory, char_index + 1024, onechar)`（0x400 起）。`check_key` 调一组 `o` 函数，每个处理 4 个字节（条件 `sum == -1` 对 33–127 的输入恒不成立、走 else）：`param1 ^= 0x24; param2 ^= 9; param3 ^= 3; ppparm4 ^= 107`，返回 `param1 ^ 112`——即对输入做按组 XOR 常量的一重加密并写回内存。
- **32 元线性方程组**：`check_key` 从内存 1053/1054... 处 `i32_load8_s` 顺序打乱地读入 32 个变量 v5..v36，再调 `ooo...(1052,1053,1054,1055)` 计算：`if (45*v5 + 248*v6 + ... + 48*v36 == 359512 && 131*v5 + ... )`（多个 32 变量系数方程）。
- **z3 求解 + 二重解密**：32 个 `Int` 变量，`Solver().add(And(...))` 抄方程，`sat` 后按变量取值得到中间串（原文为 `S0m3time_l1tt1e_c0de_1s_us3ful33`），再按每个位置的 XOR 常量（如 `in[0]=c[0]^0x18; in[1]=c[1]^0x9; ...`）得到最终输入。

## 触发条件

- Android APK 逆向题：layout 中仅 WebView 可见（其余控件 invisible）；Java 调 JNI 取 URL/字符串再 loadUrl。
- so 中 `JNI_OnLoad/init_proc` 做数据段 XOR 解密（字符串/HTML），并在本地端口起 socket HTTP 服务；WebView 的 JS 内嵌 WebAssembly。
- WASM 的 check 是「字符×系数求和==常数」的线性方程组（外加一层按位置 XOR）。

## 利用步骤

1. jadx 看 manifest（只有一个 MainActivity）与 layout：EditText/Button/TextView 为 `invisible`，WebView 为 `visible` → 界面是网页，输入在网页里。
2. 看 MainActivity：`loadUrl(gogogoJNI.sayHello())`、`setJavaScriptEnabled(true)`；JNI `check_key`（srand(0x32) + 固定串的 rand()%128 比对）是假校验。
3. IDA 打开 armeabi-v7/libgogogo.so：`sayHello` 先 Create Function 再 F5；IDC `Byte(0x2d28+i)^0x66`（i<21）得 `http://127.0.0.1:8000`。
4. 跟 `JNI_OnLoad` → `init_proc`：IDC 从 0x4004 起 XOR 0x67 解 34291 字节得 HTML；确认 getaddrinfo 端口 8000 的 socket 线程。
5. 从 HTML 复制 wasm hex 串 → `data.bin` → `wasm2c data.bin -o test.c` → `gcc -c test.c -o test.o` → IDA 打开 .o。
6. 定位导出：`set_input_flag_len`（存 1224）、`set_input_flag`（存 1024+i）、`check_key`（o 函数 4 字节 XOR 一重加密 + 32 元线性方程组）。
7. 把方程组抄进 z3（32 个 Int，变量名 m24..m55 按 IDA 对照），`s.check()==sat` 取 model 得中间串；再按 XOR 常量表做二重解密得最终输入。

## PoC

IDC 解 URL（0x2d28 起 21 字节 XOR 0x66）：

```
#include <idc.idc>
static main()
{
    auto addr = 0x2d28;
    auto i;
    for(i=0; i != 21; ++i) Message("%c", Byte(addr+i)^0x66);
}
```

IDC 解 HTML（0x4004 起 34291 字节 XOR 0x67）：

```
#include <idc.idc>
static main()
{
    auto addr = 0x4004;
    auto i = 34291;
    while(i) { --i; Message("%c", Byte(addr++)^0x67); }
}
```

wasm 导出与 JS 校验（原文 HTML 片段）：

```javascript
if(value.length != 32) { tips = "Not Correct!"; return; }
instance.exports.set_input_flag_len(value.length);
for (var ii = 0; ii < value.length; ii++)
    instance.exports.set_input_flag(value[ii].charCodeAt(), ii);
var ret = instance.exports.check_key();   // == 1 才 Congratulations
```

z3 方程组（节选）：

```python
from z3 import *
v5 = Int('m53'); v6 = Int('m52'); ...; v36 = Int('m54')
s = Solver()
s.add(And(45*v5 + 248*v6 + 20*v7 + ... + 48*v36 == 359512,
          244*v5 + 196*v6 + ... == 393331,
          185*v5 + 196*v6 + ... == 430295, ...))
if s.check() == sat:
    m = s.model()   # 按变量逐个取值
```

二重解密（按位置 XOR 常量，节选）：

```c
unsigned char c[33] = "S0m3time_l1tt1e_c0de_1s_us3ful33";
in[0] = c[0] ^ 0x18; in[1] = c[1] ^ 0x09; in[2] = c[2] ^ 0x03; in[3] = c[3] ^ 0x6b;
in[4] = c[4] ^ 0x01; in[5] = c[5] ^ 0x5A; in[6] = c[6] ^ 0x32; in[7] = c[7] ^ 0x57;
/* ... in[19]=c[19], in[26]=c[26], in[31]=c[31] 不异或 ... */
```

## 变体与关联

- WASM 静态（wasm2c/IDA/JEB）+ 动态（浏览器 devtools/wat/内存）双路径见 `code-analysis-reverse-wasm-browser-debug-memory-helpers`；内嵌 wasm 方程组求解见 `ctf-reverse-embedded-wasm-gc-function-references-devtools-equation-solve`；Z3 求解逆向约束方程组的注意点（按变量列表取 model、移位/或改写）见 `ctf-reverse-z3-constraint-equation-solve`。
- 同族 Android「隐藏入口 + JNI 本地门」逆向卡：`mobile-android-apk-native-gate-hidden-activity-decrypt`。
- 变体：本地 HTML 也可经 `file:///android_asset` 加载；wasm 也可直接 JS 内 Uint8Array 硬编码；一重加密可为任意按字节 XOR 常量。
- 边界：wasm 为 Go/Rust 编译或带 GC/函数引用类型时 wasm2c 可能失败（需转 devtools 动态法）；方程组非线性时 z3 可能不 sat。

## 检测与防御

- 逆向视角：先识别「界面其实在 WebView/本地服务里」再顺着 JNI_OnLoad 找解密数据；识别出 32 元线性方程组后用 z3-solver 直接解，不要手算或硬套 matrix 工具。
- 防守/出题视角：客户端校验（含 WASM）只提高门槛，不是安全边界；隐蔽入口与假校验能增加分析成本但挡不住静态 XOR 与 z3。
