---
id: mobile-android-flutter-rust-bridge-frb-dispatcher-reverse
title: Flutter + flutter_rust_bridge 应用逆向：blutter 恢复 Dart 符号定位入口，对 librust_lib 导出表布断点守 frb_pde_ffi_dispatcher_sync 跟入 Rust 校验逻辑
type: scenario
domain: mobile
path: mobile/android
technique: flutter-rust-bridge-frb-dispatcher-reverse
tags:
- android
- flutter
- rust
- flutter-rust-bridge
- reverse
- frida
- blutter
- ida
- native
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1157
  verified_at: '2026-12-13T13:07:03+08:00'
  notes: 已对照原文通读全文与20张图片核对；libapp.so与librust_lib识别、blutter符号恢复、导出表断点命中frb分发器并在IDA逐层跟入校验函数的流程与原文一致；卡片已泛化，未含题目与答案信息
url: /docs/mobile/android/mobile-android-flutter-rust-bridge-frb-dispatcher-reverse/
draft: false
kb_aliases:
- flutter_rust_bridge 逆向
- frb_pde_ffi_dispatcher_sync
- librust_lib 断点
- Rust FFI 逻辑定位
- Flutter Rust 混合应用逆向
- blutter 恢复 Dart 符号
---

## 一句话结论

Flutter 应用的业务逻辑不在 dex 而在 `libapp.so`，若 Dart 侧再通过 flutter_rust_bridge 调用 `librust_lib_*.so` 里的 Rust 代码，则单靠 blutter/IDA 静态分析 libapp.so 只能看到 FFI 包装调用；用 blutter 恢复符号先定位 Dart 业务函数与它对 Rust 的调用点，再在 IDA 里对 Rust 库的全部导出函数下断点，输入测试数据后命中的 `frb_pde_ffi_dispatcher_sync` 就是 Dart→Rust 的同步分发入口，逐层跟入即可到达真正的校验/加密逻辑并还原算法。

## 原理

- Flutter release 构建把 Dart 代码 AOT 编译进 `libapp.so`，Java 层只剩继承 `io.flutter.embedding.android.FlutterActivity` 的空壳 MainActivity；判断是否 Flutter 的依据是 APK 内同时存在 `lib/<abi>/libapp.so` 与 `libflutter.so`。
- blutter 解析 Dart 快照的元数据（类名、函数名、对象布局），生成 `addNames.py` 等 IDA 脚本；导入后函数名恢复为 `包名_类名_方法名_偏移` 形式，可在函数窗口按名字定位业务入口（如主页面 State 的 test/validate 方法），并看到其中对 `flutter_rust_bridge$...` 生成函数的调用。
- flutter_rust_bridge（FRB）生成的 Dart 绑定最终通过 FFI 调进同名 crate 编译出的 Rust 动态库，默认文件名形如 `librust_lib_<crate>.so`，导出符号里有 `frb_pde_ffi_dispatcher`（异步）与 `frb_pde_ffi_dispatcher_sync`（同步）两个分发器。Dart 侧的每次 Rust 调用都会先进入对应分发器，再由它按函数 ID 转发到具体业务函数——这是 Dart/Rust 边界的唯一咽喉。
- 因此在 Rust 库上做动态调试时，无需先从反编译里盲猜入口：对导出表批量下断点（或在 `frb_pde_ffi_dispatcher_sync` 上单独下断点），触发一次业务操作就会在分发器停住，沿 `BL` 目标逐层跟入即可到达真正的校验函数；Rust 代码保留较多元信息（panic 字符串、函数签名痕迹），比纯 Dart 快照更易读。
- 静态侧也可用 IDA 打开 libapp.so 的反编译结果验证调用关系：业务方法里出现 `包名_src_rust_api_simple::<mangled>_<offset>()` 之类的调用，说明校验在 Rust 库内，据此切换到 native 动态调试。

## 触发条件

- 目标 APK 为 Flutter 应用（`libapp.so` + `libflutter.so`），且 `lib/<abi>/` 下存在 `librust_lib_*.so`（或符号里可见 `frb_pde_ffi_dispatcher*`），即 Dart 通过 flutter_rust_bridge 调用 Rust。
- 关键逻辑（注册码/口令校验、签名、加解密）在 Rust 侧，Dart 侧只做界面与参数传递。
- 具备动态调试条件：可 root 的设备或模拟器、与目标 ABI 匹配的 IDA android_server/lldb-server，或可注入 Frida 的测试环境。
- 能运行 blutter（或 reFlutter 重打包）恢复 Dart 符号，用于定位触发 Rust 调用的业务动作。

## 利用步骤

1. 解包 APK：确认 `lib/arm64-v8a/libapp.so`、`libflutter.so`；jadx 查看 MainActivity 是否只继承 FlutterActivity（业务不在 Java 层）。
2. 用 blutter 解析 libapp.so 生成符号与 IDA 脚本（`ida_script/addNames.py`），在 IDA 中导入恢复函数名；也可用 reFlutter 选 “Display absolute code offset for functions” 重打包并签名，安装后同样能得到函数偏移与 dump。
3. 在恢复后的函数窗口搜 main/业务关键词，找到主页面 State 的校验方法；反编译确认它调用 `flutter_rust_bridge$...`/`<包名>_src_rust_api_...` 形式的函数——即逻辑进入 Rust 库。
4. IDA 打开 `librust_lib_*.so`，在 Exports 窗口找到 `frb_pde_ffi_dispatcher_sync`（以及异步版本）并下断点；也可对全部导出函数批量下断点兜底。
5. 启动 IDA 远程调试（android_server/lldb-server 附加目标进程），在 App 中输入测试值触发校验；断点命中 `frb_pde_ffi_dispatcher_sync` 后记录调用栈与寄存器参数。
6. 在分发器内沿 `BL` 逐层步入（原文连续跟入多层），越过分发/参数编组代码后到达业务校验函数：常见形态是先做长度、固定分隔符/前缀判断，再对分组数据做一批算术比较。
7. 还原算法：把校验函数的比较式抄成约束（如每组 8 字节的线性/乘法混合表达式），用 z3 逐组求解得到输入内容，回填 App 验证。
8. 若 Dart 侧也需要加速，可按 blutter 给出的偏移用 Frida hook 业务方法或 Rust 导出函数，dump Tagged 参数确认传入数据。

## PoC

Rust 侧分发器定位（IDA Exports 中可见，地址随版本变化）：

```text
.text:...  EXPORT frb_pde_ffi_dispatcher_sync
.text:...  ; int64 fastcall frb_pde_ffi_dispatcher_sync(int, int64, unsigned ...)
.text:...  STR  X30, [SP,#var_10]!
.text:...  BL   sub_...          ; 跟入这里继续步进
```

Dart 侧 hook 骨架（偏移由 blutter 输出/函数名后缀给出，示例为通用形态）：

```javascript
function hookDartFunc(offset) {
    var libapp = Process.findModuleByName("libapp.so");
    Interceptor.attach(libapp.base.add(offset), {
        onEnter: function (args) {
            // Dart AOT 下参数为 Tagged 指针，可用 blutter_frida.js 的
            // getTaggedObjectValue 解析字符串/对象
            console.log(hexdump(ptr(this.context.x0)));
            console.log(hexdump(ptr(this.context.x1)));
        }
    });
}
```

约束求解（把校验函数每组比较式写成 z3 约束即可，下面是结构示意）：

```python
from z3 import *
b = BitVecs("b0 b1 b2 b3", 8)
s = Solver()
for v in b:
    s.add(And(48 <= v, v <= 127))          # 可打印字符约束
s.add((b[0] * 3 + b[1] - b[2]) & 0xffffffff == 0x1234)  # 按目标函数实际表达式填写
print(s.model() if s.check() == sat else "unsat")
```

## 变体与关联

- 变体：异步调用走 `frb_pde_ffi_dispatcher`；新版 flutter_rust_bridge 可能改名/改签名，应以目标 so 的实际导出为准。Rust 库被 strip 时，导出表里的 FRB 符号仍是最好的锚点。
- 变体：纯 Dart 逻辑直接用 blutter 符号 + Frida hook（见 [[mobile-android-flutter-sign-blutter-md5-sink-hook]] 的 MD5 Sink hook 思路）；Rust 侧逻辑则用本卡的导出表断点法。
- 关联：[[mobile-android-flutter-ssl-unpin-rsa-aes-traffic-decrypt]]（Flutter 抓包与 libflutter.so hook）；反调试点可用 reFlutter 重打包获得 offset/dump，或用 blutter 的 `addNames.py` 恢复符号。
- 边界：目标不是 Flutter/不含 FRB 库时无效；IDA 远程调试需要 root/可附加环境，反调试会干扰断点；Rust 侧若做了符号裁剪与内联，分发器到业务函数的跳转链可能被合并，需要结合静态交叉引用。

## 检测与防御

- 检测（防守方视角）：APK 内出现 `librust_lib_*.so` 与 FRB 分发器导出符号说明逻辑边界在 Rust；客户端校验函数被动态附加调试时难以从服务端感知，应把安全判断放服务端。
- 防御：不要把许可证/口令等判定的最终结论放在客户端（无论 Dart 还是 Rust）；Rust 库裁剪符号、混淆 crate 名与 FRB 符号名、开启反调试；关键结果由服务端签名验证。
- 加固：FRB 接口只暴露必要的最小能力，避免客户端持有可用于伪造的密钥或完整校验算法。
