---
id: mobile-android-frida-libc-sendto-recvfrom-native-socket-capture
title: Native 层 socket 流量抓取：Frida hook libc.so 的 sendto/recvfrom 并打印 native 调用栈，绕过 Java 层抓包盲区
type: scenario
domain: mobile
path: mobile/android
technique: frida-libc-sendto-recvfrom-native-socket-capture
tags:
- android
- frida
- native
- hook
- socket
- traffic-capture
- libc
- dynamic-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1145
  verified_at: '2026-12-13T10:35:20+08:00'
  notes: 已对照原文全文与33张图片核对 JNI到libopenjdk到libc sendto/recvfrom调用链与Frida脚本细节一致 无来源泄漏字段
url: /docs/mobile/android/mobile-android-frida-libc-sendto-recvfrom-native-socket-capture/
draft: false
kb_aliases:
- JNI socketWrite0 socketRead0 抓包
- NET_Send NET_Read 调用链
- libc sendto hook
- recvfrom hook
- native socket 抓包
- Java 层 hook 抓不到流量
---

## 一句话结论

当目标 App 的 socket 收发在 Native/JNI 层完成、Java 层的 OkHttp/Socket hook 抓不到数据时，可以先从 AOSP 源码确认调用链 `SocketOutputStream_socketWrite0/SocketInputStream_socketRead0 → NET_Send/NET_Read → sendto/recvfrom`，再用 Frida 直接 hook `libc.so` 导出的 `sendto`/`recvfrom`：在 `onLeave` 里按参数 `fd/buf/len` 用 `Socket.peerAddress` 解析连接并 `hexdump` 缓冲区，即得到明文收发内容；配合 `Thread.backtrace` + `DebugSymbol.fromAddress` 打印 native 栈，可把每一条流量归因到具体 so/调用方。

## 原理

- **JNI 层命名可定位**：Android 对 JNI 函数要求 `类名_函数名` 格式，全局搜索 `SocketOutputStream_socketWrite0`、`SocketInputStream_socketRead0` 即可在 AOSP 找到 `libcore/ojluni/src/main/native/SocketOutputStream.c` 与 `SocketInputStream.c`，其中发送用 `NET_Send(fd, buf, len, 0)`、接收用 `NET_Read(fd, buf, len)`。
- **库边界可定位**：同目录 `Android.bp` 的模块 `name` 为 `libopenjdk_native_srcs`，对应编译产物 `libopenjdk.so`；`adb pull /system/lib/libopenjdk.so` 后 IDA 可见 `j_j_NET_Send → j_NET_Send → NET_Send → j_sendto → sendto → __imp_sendto`，即 `sendto/recvfrom` 在 libopenjdk.so 内只是导入符号，调用链继续进入 libc。
- **libc 是用户态最后一站**：`libc.so` 中 ARM 版 `sendto` 直接 `MOVW R7,#0x122; SVC 0` 发起系统调用（`recvfrom` 为 `MOV R7,#0x124`），进入内核；bionic 的 `send()/recv()` 包装函数实现就是 `return sendto(...)/recvfrom(...)`，所以 app 里写 `send/recv` 或 `sendto/recvfrom` 最终都落到这两个导出。
- **为什么 hook libc 能覆盖 Java 层盲区**：Java `Socket`、OkHttp、自写 native 代码的上层形态各异，但只要最终走 bionic 的 socket 导出，数据都会经过 `sendto/recvfrom` 的 `buf/len` 参数；hook 这两个函数即可与上层框架解耦地捕获收发。TLS 流量在此处仍是密文，需改 hook `SSL_write/SSL_read` 才能拿明文，这是该手法的适用边界。
- **栈回溯用于归因**：`Thread.backtrace(context, Backtracer.ACCURATE)` 取得返回地址数组，`DebugSymbol.fromAddress` 符号化成 `模块!符号+偏移`，可区分同一进程内多个 so 的 socket 调用，定位到真正发包的 native 模块/函数。

## 触发条件

- 目标 App 跑在可注入 Frida 的 Android 环境（root + frida-server，或重打包/调试环境）；文章实测设备为 nexus5（aarch64），x86_64 模拟器上内核层表现不同。
- 目标进程的流量最终调用 libc 的 `sendto/recvfrom`（常规 TCP/UDP socket 均满足；直接 `svc` 系统调用或静态链接 libc 的自定义实现除外）。
- 需要查看的是明文（HTTP/自定义 TCP 协议）；HTTPS 需另行 hook BoringSSL 的 `SSL_write/SSL_read`。
- 进程无强 Frida 检测，或已配合反检测手段。

## 利用步骤

1. 确认调用链（可选但建议）：在 AOSP 搜索 `SocketOutputStream_socketWrite0`/`SocketInputStream_socketRead0`，经 `android.bp` 确认所属 so（`libopenjdk.so`）；`adb pull` 后 IDA 跟到 `__imp_sendto/__imp_recvfrom`，再到 `libc.so` 看 `SVC 0`。
2. 编写/注入 Frida 脚本：`Process.getModuleByName("libc.so").getExportByName("sendto"/"recvfrom")` 取地址。
3. `Interceptor.attach` 的 `onEnter` 保存 `args[0..4]`（fd、buf、len、flags、addr）；`onLeave` 中若 `len>0`，用 `Socket.type/peerAddress/localAddress` 解析五元组并 `hexdump(buf, {length: len})` 输出数据。
4. 在 `onEnter`/`onLeave` 调用 `Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress)` 打印 native 栈，定位发包模块。
5. UDP 场景解析 `sockaddr_in`：端口在 `addr+2`（大端 u16）、IP 在 `addr+4`（4 字节），把 peer 地址与 hexdump 一起输出。
6. 运行目标功能（如触发一次 HTTP 请求），核对 hook 输出中的请求行/响应头与线程 id、时间戳，完成流量归因。

## PoC

最小 hook 骨架（按原文脚本改写，仅保留关键逻辑）：

```javascript
function hook_libc() {
  var libc = Process.getModuleByName("libc.so");
  ["sendto", "recvfrom"].forEach(function (name) {
    Interceptor.attach(libc.getExportByName(name), {
      onEnter: function (args) {
        this.fd = args[0]; this.buf = args[1]; this.len = args[2].toInt32();
      },
      onLeave: function (ret) {
        if (this.len <= 0) return;
        var peer = Socket.peerAddress(this.fd.toInt32());
        var stack = Thread.backtrace(this.context, Backtracer.ACCURATE)
          .map(DebugSymbol.fromAddress).join("\n");
        console.log(name + " peer=" + JSON.stringify(peer) + "\n" + stack +
          "\n" + hexdump(this.buf, { length: this.len }));
      }
    });
  });
}
setImmediate(hook_libc);
```

实测输出（示意）：`go into libc.so->sendto` 后 hexdump 中出现 `GET / HTTP/1.1`、`Host:`、`User-Agent: ...`，`recvfrom` 侧出现 `HTTP/1.1 200 OK`、`Server: nginx` 等响应内容。

## 变体与关联

- **hook 点变体**：`send/recv/sendmsg/recvmsg/sendto/recvfrom` 均可作为入口；TLS 明文改用 `libssl.so` 的 `SSL_write/SSL_read`；WebSocket/gRPC 在其上层再解帧。
- **归因变体**：`Thread.backtrace` 之外可用 `Stalker` 或 Unidbg 模拟执行定位调用方；`dladdr` 手动栈回溯见 [[mobile-android-native-fp-chain-manual-backtrace-dladdr]]。
- **同类抓包卡**：Java 层 OkHttp/uni-app 抓包见 [[mobile-android-uniapp-traffic-capture-okhttp-hook-encryption-locate]]；按报文关键字定位加密函数见 [[mobile-android-frida-locate-cipher-by-packet-string-log-plaintext]]。
- **边界**：App 若绕过 libc 导出直接 `svc` 系统调用、静态链接自有 libc、或使用内核态转发，则 libc hook 失效，需退到 strace/ftrace/eBPF 等系统调用层手段；强 Frida 检测会导致 attach 失败或进程退出。

## 检测与防御

- **蓝队/App 自身**：监控 `ptrace` attach 与 frida-server 特征端口/线程名；对关键 socket 调用做完整性校验或内联检测；HTTPS 全站启用证书绑定可阻止中间人代理，但阻止不了进程内 hook，真正的缓解是把敏感逻辑放入 TEE/服务端。
- **红队/分析侧注意**：只在授权环境使用；hook 时注意缓冲区长度上限与空指针，避免把检测方进程打崩。
- **取证价值**：抓到的 buf 可直接作为协议逆向与加密分析的输入；native 栈可定位负责通信的 so，为后续静态分析缩小范围。
