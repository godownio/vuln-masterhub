---
id: mobile-android-so-native-signature-check-keypatch-jnz-jz-dynamic-zf-bypass
title: Android .so 原生签名校验绕过：Keypatch 把 jnz 改 jz（或 hex 改机器码）重打包过签，IDA 远程 attach 在断点把 ZF 置 1 动态过签
type: scenario
domain: mobile
path: mobile/android
technique: android-so-native-signature-check-keypatch-jnz-jz-zf-register-bypass
tags:
- android
- native
- so
- jni
- signature-check
- repack
- bypass
- keypatch
- ida
- dynamic-debugging
- zf-flag
- reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T22:10:16+08:00'
  notes: 已对照原文全文与 26 张图核对：图01/10 logcat 原始 hello 52pojie!→patch 后 hello peanuts!；图02/03 apktool 解包与 lib/x86/libJniTest.so；图04 Java_com_jwxdxnx06_myJNI_sayHello；图05-08、09 hex 修改与 Apply patches to input file 对话框（Start EA LOAD:00000000、End EA 0:000002020、libJniTest.so）；图11 字符串（JNI获取到的签名是%s、签名一致、koudai、签名不一致 退出程序、black、登陆成功、登陆失败）；图12 v5 签名 hex 串；图13 v9=*v8++==*v5++ 比较循环与 exit(0)；图14-16 Keypatch 与 jnz loc_827→jz 图；图17 JNI获取到的签名是 308204a8...；图18 jnz loc_827 断点；图19 android_x86_server Listening 0.0.0.0:23946；图20-23 调试设置 127.0.0.1:23946 与进程 2512 [32] demo2.jni.com.myapplication；图24 IDA Debug View text:AF2827A2 jnz loc_AF282827、EFL 00200206；图25 Modify value/Toggle value；图26 logcat 签名一致，均与卡片一致。修正：卡片原写“x86 短跳 75 xx→74 xx”，但图24 显示 AF2827A2 的 jnz 下一条指令在 AF2827A8（6 字节），且目标 loc_AF282827 距离 0x85 超 rel8 范围，实为近跳 0F 85→0F 84；已按截图改为 6 字节近跳并同步 staging。affected_versions 留空正确（无版本声明）。dedup 除自身外 top 候选为 Java 层签名校验、其它 Android 逆向/反调试卡（related），非同链。skipped 1 项为 sayHello 字符串 hex 简单 patch 工具教程，流程已并入本卡，理由成立。卡片无赛事名、无来源/URL。未实测。
url: /docs/mobile/android/mobile-android-so-native-signature-check-keypatch-jnz-jz-dynamic-zf-bypass/
draft: false
kb_aliases:
- so 层签名验证绕过
- native 签名校验 patch
- Keypatch jnz 改 jz
- 修改 ZF 寄存器绕过签名校验
- Android so 反二次打包
- 签名不一致 退出程序
- 重打包签名校验动态调试
---

## 一句话结论

APK 重打包重签后，若签名校验写在 .so 的 JNI 代码里（取当前 APK 签名与硬编码期望值比较，不一致就打印“签名不一致 退出程序”并 `exit(0)`，不一致分支由 `rep cmpsb` 之后的 `jnz` 决定），有两条绕过路径：① 静态 patch——在 IDA 里把比较后的 `jnz loc_827` 用 Keypatch 改成 `jz loc_827`（或 hex 改机器码），`Apply patches to input file` 回写 so 后 apktool 重打包重签；② 动态改寄存器——不 patch 文件，用 `android_x86_server` + `adb forward tcp:23946` 让 IDA attach 进程，断在 `jnz` 处，命中时 EFL 中 ZF=0，手动把 ZF 改成 1 让 `jnz` 不跳，程序落入“签名一致”分支继续执行。

## 原理

- **校验位置在 native 层**：重打包重签（换签名）后运行，logcat 先输出 `JNI获取到的签名是 308204a8...`，随后“签名不一致 退出程序”并直接退出；Java 层只有 native 方法声明，校验逻辑在 `lib/x86/libJniTest.so` 里，通过 JNI 调 `PackageManager`/`getPackageInfo` 取当前 APK 的签名并转成 hex 串，再与 so 内的期望值逐字节比较（IDA 反编译可见 `v5` 为长 hex 签名串、`v9 = *v8++ == *v5++` 的循环）。字符串窗口里可见成对明文字符串 `签名一致` / `签名不一致 退出程序`，以及同函数的 `koudai`、`black`、`登陆成功`、`登陆失败` 等后续分支。
- **关键跳转**：该比较循环末尾是 `rep cmpsb`（逐字节比较），紧接着 `jnz loc_827`：不匹配时 ZF=0，`jnz` 跳向“签名不一致 退出程序”+`exit(0)` 的分支；匹配时 ZF=1 不跳，落入“签名一致”分支。重打包后的签名必然与内置值不同，所以正常逻辑一定走到退出分支。
- **静态过签（改条件跳转）**：把 `jnz` 改成 `jz` 后条件反转——重打包签名不匹配（ZF=0）时 `jz` 不跳，正好从 `jnz` 的下一句继续执行进入成功分支（对官方包反而会跳去退出，但重打包场景不关心）。等价于直接篡改 `.text` 里的条件跳转 opcode（本例 `jnz loc_AF282827` 位于 `AF2827A2`、距目标 0x85，是 6 字节近跳 `0F 85` → `0F 84`，具体字节以目标指令为准）。
- **动态过签（改 CPU 标志位）**：不改文件，在 `jnz` 处下断，命中时寄存器窗口 `EIP` 指向该指令、`EFL 00200206`（ZF=0）。`jnz` 是否跳转只取决于 EFLAGS.ZF，因此把 ZF 从 0 置 1（或直接右键 Toggle value 翻转）后再 F9，CPU 按“比较相等”处理，不跳转，走“签名一致”路径。
- **为什么成立**：校验结论完全由本地一条条件分支决定，而攻击者同时控制两处输入——静态时重新打包后的指令字节（可任意改），动态时调试器可读写被 attach 进程的寄存器（ptrace）。没有服务端参与、没有用签名结果派生后续密钥，单点分支一改即失效。
- **边界**：Keypatch 插件的自动汇编在原文 x86 环境成功，ARM 环境下可能不成功，需手改机器码（ARM 条件跳转 `B.EQ/B.NE`）或改用其他方式；`Apply patches to input file` 写入 so 后需回编译并重签 APK 才会生效；动态方案要求设备能运行调试 server 且允许 attach（同 uid/root，常借助模拟器），若 so 有反调试/反 attach 或 CRC 自校验需一并处理。

## 触发条件

- Android App 把 APK 签名/证书校验放在 `.so`（JNI）中；重打包重签后运行时提示“签名不一致/请使用官方版本”等并退出，logcat 可见签名 hex 日志。
- 可解包 APK（`apktool d`）并取得目标 ABI 目录下的 `lib*.so`（如 `lib/x86/libJniTest.so`），能用 IDA 定位 JNI 函数与比较分支。
- 静态路线：能回编译、重签名并安装（若另有 so/dex 完整性校验需先绕过）。
- 动态路线：设备/模拟器上可运行 IDA 的 `android_x86_server`（或对应架构 server）并允许调试器 attach，反调试不阻断 attach。

## 利用步骤

1. 解包 APK：`apktool d app-debug.apk`，按设备 ABI 找 so（示例为 `lib/x86/libJniTest.so`）；重打包重签后运行，logcat 看到 `JNI获取到的签名是 ...` 与 `签名不一致 退出程序`，确认校验在 native 层。
2. IDA 打开 so，定位 JNI 函数，看字符串窗口/交叉引用找到 `签名一致`、`签名不一致 退出程序` 所在验证函数；反编译可见签名 hex 串比较循环，汇编视图看到 `rep cmpsb` 后紧跟 `jnz loc_827`。
3. 静态 patch：光标停在 `jnz loc_827`，右键 Keypatch → Patcher（Ctrl-Alt-K），改为 `jz loc_827`（后会显示 `Keypatch modified this from: jnz loc_827`）。若 Keypatch 在目标架构不成功，可切到 hex 视图直接改指令字节（如本例为近跳 `0F 85` → `0F 84`，具体字节以目标指令为准；F2/右键 Edit 改完 Apply changes）。
4. 回写 so：IDA 菜单 Edit → Patch program → Apply patches to input file...，填写起止 EA（示例 Start EA `LOAD:00000000`、End EA `0:000002020`，覆盖补丁地址所在段即可），Input file 选解包出的 `libJniTest.so`；然后 `apktool b` 重打包、重签、安装运行，logcat 出现 `签名一致`。
5. 动态路线（不 patch 文件，用原始重打包包）：把 `android_x86_server` push 到 `/data/local/tmp` 并 `chmod 777` 运行，看到 `Listening on 0.0.0.0:23946`；执行 `adb forward tcp:23946 tcp:23946`。
6. IDA 选 Debugger → Attach to process，Debugger/Process options 填 Hostname `127.0.0.1`、Port `23946`；进程列表里搜子串 `demo`，选择示例进程（如 `2512 [32] demo2.jni.com.myapplication`）attach。
7. 在 `jnz loc_827`（示例地址 `text:AF2827A2`）下断；当程序运行到断点时，寄存器窗口确认 `EIP` 指向该指令、`EFL 00200206`（ZF=0）。
8. 在 EFL/ZF 上右键 Modify value...，把 ZF 从 0 改为 1（或 Toggle value 翻转），F9 继续运行；`jnz` 因 ZF=1 不跳转，落入“签名一致”分支，logcat 输出 `签名一致`。
9. 后续若还有 `koudai`/`black` 包名之类的判断分支，按同法继续 patch 或改标志位。

## PoC

```text
; 原始（重打包签名不匹配，ZF=0，jnz 跳到失败分支）
.text:AF2827A0  rep cmpsb
.text:AF2827A2  jnz loc_AF282827   ; ← 目标，跳到 "签名不一致 退出程序" + exit(0)

; Keypatch / hex 修改后（x86 6 字节近跳 0F 85 → 0F 84，本例）
.text:AF2827A0  rep cmpsb
.text:AF2827A2  jz  loc_AF282827   ; 不匹配(ZF=0)时不跳，落入 "签名一致" 分支
```

```bash
# 静态：回写补丁到 libJniTest.so 后重打包重签
# IDA: Edit → Patch program → Apply patches to input file... (Start/End EA 覆盖补丁地址)
apktool b app-debug -o patched.apk
# 用自定义签名重新签名并安装，logcat 应输出 "签名一致"

# 动态：不修改 so，attach 后改标志位
adb push android_x86_server /data/local/tmp/
adb shell "cd /data/local/tmp && chmod 777 android_x86_server && ./android_x86_server"
# Listening on 0.0.0.0:23946
adb forward tcp:23946 tcp:23946
# IDA: Debugger → Attach to process; Hostname 127.0.0.1, Port 23946; 搜索 demo 选中应用进程
```

```text
# 断在 text:AF2827A2 jnz loc_AF282827 时寄存器窗口（原文截图）：
EIP = AF2827A2
EFL = 00200206   ; ZF=0
# 右键 EFL/ZF → Modify value... 把 ZF 置 1（或 Toggle value），F9 继续
# logcat: 签名一致
```

## 变体与关联

- **Java 层签名/包名校验**：[[mobile-android-repackage-signature-package-check-bypass]]（jadx 定位 `checkPackage`，注释调用或 if 取反；校验不在 so 而在 Java/smali 时用该路线）。
- **IDA 远程调试 so 环境搭建**：[[mobile-android-ida-remote-debug-so-x86-server]]（`android_x86_server` + `adb forward tcp:23946` + attach 的通用流程）。
- **重打包后 CRC 自校验边界**：[[mobile-android-apk-so-dex-crc-selfcheck-repack-bypass]]（参考值取自 APK 自身时重打包同步更新导致校验失效）。
- **Keypatch/反调试 patch**：[[mobile-android-so-antidebug-port-tracerpid-process-keypatch-bypass]]（Keypatch 改 `jz→jnz`、hex 改字节与反调试定位）。
- **native 请求签名动态断点**：[[mobile-android-sign-so-native-md5-calculate-generator-sig-dynamic-break]]（同类 IDA 动态断点，但目标是还原计算请求签名，不是绕过签名校验）。
- **变体**：ARM so 上 Keypatch 可能不成功，可手改 `B.EQ/B.NE` 条件跳转机器码或使用 Frida 等 hook 替换校验函数；也可直接 NOP/改返回值、修改 EIP 跳过失败分支；若校验通过后签名还参与后续解密/请求签名（结果被使用），单纯改分支可能不够，需要找出官方签名或对应的密钥派生；动态路线在真机需要可调试/root，模拟器 + x86 server 最方便。

## 检测与防御

- **不要只做本地单点分支判断**：把 APK 签名/证书摘要纳入后续密钥派生或请求签名计算（签名不符则后续通信必然失败），并上报签名摘要给服务端比对；关键校验放服务端，结合 Play Integrity/设备认证。
- **增加校验层级与耦合**：多处校验、内联/控制流平坦化，校验结果参与多处状态计算，避免一个 `jnz` 或一个标志位翻转就完全绕过。
- **反调试/反注入**：检测 `TracerPid`、ptrace attach、常见调试 server 进程/监听端口（如 23946）、root/模拟器环境；对 so 自身做完整性/CRC 校验，对重打包签名变化做告警或退出。
- **检测与响应**：关注 logcat 中 `签名不一致 退出程序`/签名 hex 日志与异常退出；服务端检测请求签名与实际签名不一致、重放/伪造签名；客户端上报完整性失败事件；监控重打包/调试器 attach 迹象。

