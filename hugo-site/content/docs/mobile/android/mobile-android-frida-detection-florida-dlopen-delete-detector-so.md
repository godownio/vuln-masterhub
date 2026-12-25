---
id: mobile-android-frida-detection-florida-dlopen-delete-detector-so
title: App 启动即杀 Frida 的两条绕过：Florida 替换 frida-server，或 dlopen Hook 定位 libmsaoaidsec.so 后删除检测库
type: scenario
domain: mobile
path: mobile/android
technique: frida-detection-bypass-florida-dlopen-locate-delete-detector-so
tags:
- android
- frida
- anti-debug
- anti-instrumentation
- dlopen
- florida
- hook
- reverse-engineering
- jni
severity: medium
confidence: high
cve: []
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1080
  verified_at: '2026-12-12T15:28:04+08:00'
  notes: 已对照原文19张图核对；Florida替换与dlopen定位libmsaoaidsec.so后删除库两条路径与截图一致；无版本区间
url: /docs/mobile/android/mobile-android-frida-detection-florida-dlopen-delete-detector-so/
draft: false
kb_aliases:
- Florida 绕过 Frida 检测
- libmsaoaidsec.so 删除
- dlopen 定位反注入 so
- frida-server 启动被杀
- 删除检测 so 绕过反调试
---

## 一句话结论

目标 App 在加载 `libmsaoaidsec.so` 后立即杀掉 Frida 进程；两条可复用的绕过手法：一是把 frida-server 换成去掉常见特征的 Florida（社区魔改版）直接即可 spawn；二是 Hook `android_dlopen_ext` 观察库加载顺序，确认进程在某个 SO 加载后终止，再从 App 的 `lib/arm64` 目录删除该检测库（或 nop 其检测函数），Frida 不再被杀。

## 原理

- **检测位于 native 早期初始化**：App 启动（spawn）后由某个 native SO 在其 `JNI_OnLoad`/构造函数中扫描 Frida 特征（进程名、maps 中的 agent、默认端口、线程名等），命中即 `exit`/杀进程，表现为 `frida -U -f <pkg>` 刚显示 Resuming main thread 就 `Process terminated`。
- **手法一：Florida 替换 server**：Florida 是社区维护的 frida-server 修改版，重命名/清理了进程名、线程名、文件与符号等常见特征。把设备上的 frida-server 替换为 Florida 后启动，Frida 16.1.4 客户端可正常 spawn 并保持存活，无需改 App。
- **手法二：定位并删除检测库**：Hook `android_dlopen_ext`，在 onEnter 打印 `args[0]` 的库路径、在 onLeave 打印同样路径；日志中每次库加载都有对应 onLeave，直到加载 `libmsaoaidsec.so` 后进程终止——由此锁定该 SO 为检测载体（也可进一步 hook `JNI_OnLoad`/导出函数确认）。设备已 root 时，进入 `/data/app/<包名>-<哈希>/lib/arm64/` 直接 `rm -f libmsaoaidsec.so`，再启动 frida-server 就不再被杀。
- **为什么删除可行**：该 SO 只是 App 安装目录下的一份随包 native 库，运行时由 `System.loadLibrary` 按路径加载；root 下删除后加载失败（或跳过），检测逻辑随之消失，而 App 主业务不依赖它即可继续运行。若 App 有 SO 完整性校验/重装自愈，则改用 Hook 在 `dlopen` onLeave 时 nop 检测函数或替换 `JNI_OnLoad` 返回值。
- 两种手法的取舍：Florida 改动面小、不碰目标 App，适合快速 hook；删除 SO 更彻底但可能因校验/后续版本自愈而失效，且需要 root 与可写 `/data/app`。

## 触发条件

- 授权逆向测试环境；目标 App 在 spawn 阶段检测并杀死 Frida（客户端能连上、刚 resume 即 terminated）。
- 设备可 root（删除安装目录 SO 需要 `adb root` 或 su）。
- 检测逻辑位于可定位的 native 库中，且不是内核级/RASP 强对抗；删除该库后 App 仍可启动（本例验证可继续运行并 hook）。

## 利用步骤

1. `frida -U -f <pkg>` 复现：显示 Resuming main thread 后立即 `Process terminated`，确认存在启动期 Frida 检测。
2. 手法一：将 Florida 版 server 推入设备并启动，替换原 frida-server，重试 spawn；本例至此客户端保持连接、不再被杀。
3. 手法二（Florida 无效或想彻底去检测）：写 `hook_dlopen` 脚本 Hook `android_dlopen_ext`，spawn 时加载脚本，观察 onEnter/onLeave 的库路径，找到"加载后进程终止"的那个 SO（本例 `libmsaoaidsec.so`）。
4. `adb root && adb shell`，`cd /data/app/<包名>-<哈希>/lib/arm64/`，`ls` 确认后 `rm -f <检测库>.so`（必要时连同其它 ABI 目录一起删）。
5. 重新启动 frida-server 并 spawn 目标 App，验证 Frida 存活；随后加载加密自吐/业务 Hook 脚本继续分析。
6. 收尾：恢复被删的 SO（重装 App 或从备份推回），清理临时 server 与脚本。

## PoC

```javascript
// hook_dlopen.js：观察库加载顺序，定位"加载后进程被杀"的检测 SO
function hook_dlopen() {
    Interceptor.attach(Module.findExportByName(null, "android_dlopen_ext"), {
        onEnter: function (args) {
            this.fileName = args[0].readCString();
            console.log(`dlopen onEnter: ${this.fileName}`);
        },
        onLeave: function (retval) {
            console.log(`dlopen onLeave fileName: ${this.fileName}`);
            if (this.fileName != null && this.fileName.indexOf("libmsaoaidsec.so") >= 0) {
                let JNI_OnLoad = Module.getExportByName(this.fileName, "JNI_OnLoad");
                console.log(`dlopen onLeave JNI_OnLoad: ${JNI_OnLoad}`);
            }
        }
    });
}
hook_dlopen();
```

```text
# 定位到检测库后（root）：
adb root
adb shell
cd /data/app/<包名>-<哈希>/lib/arm64/
ls                     # 确认 libmsaoaidsec.so 存在
rm -f libmsaoaidsec.so
# 重新启动 florida-server / frida-server，再 frida -U -f <pkg>
```

说明：脚本与命令取自本例实操（Pixel 2 / Android 10，Frida 16.1.4）；未在本机复跑。

## 变体与关联

- [[mobile-android-native-frida-antidebug-thread-bypass]]：同样用 dlopen 定位检测 SO（libnesec.so），但绕过方式是 Hook pthread_create 精准替换反调试线程；本卡是替换 server 或物理删除检测库。
- [[mobile-android-frida-antidebug-dlsym-fake-pthread-create-offset-patch]]：Hook dlsym 伪造 pthread_create 或按偏移 patch 检测子函数，与本卡"删库/nop"互补。
- [[tools-frida-source-patch-anti-detection]]：自行魔改 Frida 源码编译 server；Florida 则是他人改好的现成版本，可视为该路线的成品。
- 变体：删除失败时可只 nop 检测函数（`Interceptor.replace` 检测函数或 `JNI_OnLoad`）；多 ABI 目录（arm64-v8a、armeabi-v7a）都要处理；有 SO 校验时改用内存 patch。
- 边界：需要 root 与可写 `/data/app`；检测库被完整性质检/热更新还原时删除失效；更强 RASP/内核态检测不适用。

## 检测与防御

- 防御（App 侧）：对 native SO 做完整性校验（签名/哈希），检测安装目录库缺失与加载失败；把关键检测放入多库/交叉校验并延迟触发；使用 RASP 或内核态检测，增加删除与 patch 成本。
- 检测（安全侧）：关注设备上 frida-server 被替换为改名版本（进程名/端口/memfd 特征）、`/data/app/*/lib/*` 下 SO 被删除或修改、App 启动期异常退出等行为。
- 测试侧建议：仅在授权环境操作，操作前备份被删 SO，避免破坏目标环境。
