---
id: mobile-android-java-layer-socket-jni-hook-traffic-capture
title: Android Java 层 socket hook 点：Frida hook socketWrite0/socketRead0 与 libcore.io.Linux.sendtoBytes/recvfromBytes 抓取 TCP/UDP 数据并打印 Java 栈
type: scenario
domain: mobile
path: mobile/android
technique: frida-java-socket-jni-boundary-hook
tags:
- android
- frida
- hook
- socket
- traffic-capture
- java-layer
- libcore
- dynamic-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1153
  verified_at: '2026-12-13T12:03:59+08:00'
  notes: 已对照原文与36张图片核对：TCP socketWrite0/socketRead0 与 UDP sendtoBytes/recvfromBytes 两条 JNI 边界调用链、Frida hook 脚本、printJavaStack 实测输出（含 Linux.sendto:227/BlockGuardOs.sendto:307/IoBridge.sendto:542 栈）均一致；与既有 native libc hook 卡为互补场景，--force 理由成立；未填 affected_versions 符合原文。
url: /docs/mobile/android/mobile-android-java-layer-socket-jni-hook-traffic-capture/
draft: false
kb_aliases:
- Java 层 socket hook
- socketWrite0 socketRead0 hook
- sendtoBytes recvfromBytes hook
- libcore.io.Linux hook
- 安卓 Socket 抓包
- AOSP socket 调用链
---

## 一句话结论

App 用 Java 层 Socket/DatagramSocket 自定义协议通信时，Java 的收发最终都汇聚到 AOSP 里少数几个 native 方法：TCP 是 `java.net.SocketOutputStream.socketWrite0` / `java.net.SocketInputStream.socketRead0`，UDP 是 `libcore.io.Linux.sendtoBytes` / `recvfromBytes`。用 Frida `Java.use` 直接 hook 这些 Java 层 JNI 边界，在调用前后打印 buffer 内容、线程号与 `printJavaStack` 栈，即可在不解密 native 层的情况下捕获 TCP/UDP 收发数据，并把流量归因到 App 的具体发送/加密函数，定位关键加密 API 与潜在攻击面。

## 原理

- **TCP 调用链（AOSP android-9.0.0_r61）**：`SocketOutputStream.write(byte[])` → `socketWrite(b,0,len)` → `private native void socketWrite0(FileDescriptor fd, byte[] b, int off, int len)`；接收 `SocketInputStream.read(byte[],int,int,int)` → `socketRead` → `private native int socketRead0(fd,b,off,len,timeout)`。`socketWrite0/socketRead0` 是 JNI 声明，Java 层数据（`byte[] b`）在这一帧仍是可直接读取的 Java 数组。
- **UDP 调用链**：发送 `DatagramSocket.send(DatagramPacket)` → `PlainDatagramSocketImpl.send` → `IoBridge.sendto` → `Libcore.os.sendto` → `BlockGuardOs.sendto` → `ForwardingOs.sendto` → `Linux.sendto` → `private native int sendtoBytes(FileDescriptor fd, Object buffer, int byteOffset, int byteCount, int flags, InetAddress inetAddress, int port)`；接收对应 `Linux.recvfromBytes(..., InetSocketAddress srcAddress)`。`Libcore.os` 实际是 `BlockGuardOs(rawOs)`（rawOs 为 `Linux` 实例），`ForwardingOs` 只把调用转发给构造时传入的 `os`，所以真正的 JNI 终点是 `Linux` 类上的 `sendtoBytes/recvfromBytes`。
- **为什么在这两层 hook**：越靠近上层 API，进程内可能有多套实现（`Socket`、`SocketChannel`、OkHttp 内部 Socket 等），hook 点分散；而无论上层怎么写，走 Java socket 都会经过上述 JNI 方法。与 hook libc `sendto/recvfrom` 相比，Java 层 hook 的入参还是 Java `byte[]`/`Object` buffer（Frida 可用 `Java.array('byte', arg)` 直接还原），且能通过 `printJavaStack` 拿到完整 Java 调用栈，直接看到 App 的 `sendmsg/udpsend` 甚至加密函数名，便于下一步 hook 加密；缺点是只能覆盖 Java 层发起的 socket，native 自建 socket 或直接系统调用时失效。
- **参数与返回值语义**：`socketWrite0` 无返回值，内容在 `arg1`（byte[]）中、长度 `arg3`（len）；`socketRead0` 返回实际读取字节数，内容在 hook 后的 `arg1` 数组中，可按返回值截取。UDP 的 `sendtoBytes` 返回发送长度，`recvfromBytes` 返回接收长度；二者的 `buffer` 形参是 `Object`，用 `Java.array('byte', arg1)` 转回字节数组。TLS 流量在这一层仍是密文，要拿明文需改 hook `SSL_write/SSL_read` 或上层加密函数。
- **Frida 版本与进程启动方式**：文章用 Frida 16.1.4 `frida -U -f <package> -l hook_socket.js` 以 spawn 方式启动 App，确保 socket 类在首次通信前完成 hook；Android 9 ART 下可正常 hook `java.net` 与 `libcore.io` 的私有 native 方法。

## 触发条件

- Android 环境可运行 frida-server（root/模拟器/可调试包），能 `-f` spawn 目标 App。
- 目标 App 的 TCP/UDP 通信走 Java 层 `java.net.Socket` / `java.net.DatagramSocket`（或其上层封装如 OkHttp）；native 自行 socket 或直连 syscall 不适用。
- 需要的是 socket 层可见数据：明文自定义协议可直接读；TLS/应用层加密流量只能得到密文，需继续回溯上层加密 API。
- 目标未检测/阻断 Frida（否则先做反检测或改注入方式）。

## 利用步骤

1. 用调试器（或 Frida `Stalker`/栈打印）从 App 的发送函数（如 `sendmsg` → `OutputStream.write`）向下 step into，确认 `write/read` 实际实现是 `java.net.SocketOutputStream` / `SocketInputStream`。
2. 在 AOSP 对应版本源码（如 aospxref android-9.0.0_r61 的 `libcore/ojluni/src/main/java/java/net/`）搜索类与方法，跟到 `socketWrite0/socketRead0`（TCP）或 `IoBridge.sendto → Libcore.os → BlockGuardOs → ForwardingOs → Linux.sendtoBytes/recvfromBytes`（UDP），确认 JNI 边界即为 Java 层可 hook 的最后一站。
3. 编写 Frida 脚本：`Java.perform` 中 `Java.use('java.net.SocketOutputStream')`、`Java.use('java.net.SocketInputStream')`、`Java.use('libcore.io.Linux')`，对目标方法设置 `implementation`。
4. TCP：hook `socketWrite0` 在调用后用 `arg3` 长度打印 `arg1` 内容；hook `socketRead0` 用返回值截取 `arg1`。UDP：对 `sendtoBytes`/`recvfromBytes` 用 `.overload('java.io.FileDescriptor','java.lang.Object','int','int','int','java.net.InetAddress','int')` 精确匹配，`Java.array('byte', arg1)` 还原内容。
5. 在回调中打印 `Process.getCurrentThreadId()`、目标地址（UDP 可取 `arg5`/`arg6`）与 `printJavaStack()`，把每条流量对应到 App 的调用栈，继续定位加密/签名函数。
6. `frida -U -f <package> -l hook_socket.js` 启动，触发一次 TCP/UDP 通信，核对输出 buffer 与 App 发送内容一致。

## PoC

TCP 关键 hook（结构同原文）：

```javascript
Java.perform(function () {
  var S = Java.use('java.net.Socket');
  S.$init.overload('java.lang.String', 'int').implementation = function (ip, port) {
    console.log('new Socket: ' + ip + ':' + port);
    return this.$init(ip, port);
  };
  var IS = Java.use('java.net.SocketInputStream');
  IS.socketRead0.implementation = function (fd, b, off, len, timeout) {
    var n = this.socketRead0(fd, b, off, len, timeout);
    console.log('[read] size=' + n + ' data=' + JSON.stringify(b));
    return n;
  };
  var OS = Java.use('java.net.SocketOutputStream');
  OS.socketWrite0.implementation = function (fd, b, off, len) {
    console.log('[write] len=' + len + ' data=' + JSON.stringify(b));
    return this.socketWrite0(fd, b, off, len);
  };
});
```

UDP 关键 hook：

```javascript
var Linux = Java.use('libcore.io.Linux');
Linux.sendtoBytes.overload('java.io.FileDescriptor', 'java.lang.Object', 'int', 'int', 'int', 'java.net.InetAddress', 'int')
  .implementation = function (fd, buf, off, cnt, flags, addr, port) {
    var n = this.sendtoBytes(fd, buf, off, cnt, flags, addr, port);
    console.log('[udp send] ' + addr + ':' + port + ' len=' + n + ' data=' + Java.array('byte', buf));
    printJavaStack('sendtoBytes');
    return n;
  };
Linux.recvfromBytes.overload('java.io.FileDescriptor', 'java.lang.Object', 'int', 'int', 'int', 'java.net.InetSocketAddress')
  .implementation = function (fd, buf, off, cnt, flags, src) {
    var n = this.recvfromBytes(fd, buf, off, cnt, flags, src);
    console.log('[udp recv] ' + src + ' len=' + n + ' data=' + Java.array('byte', buf));
    printJavaStack('recvfromBytes');
    return n;
  };
```

实测输出中 `socketWrite0` 打印出 `{"msgtype":"heart"}` 的字节数组，UDP hook 打印 `sendtoBytes > len: 20 --content: i am from udpclient!` 并附完整 Java 栈（`Linux.sendtoBytes → Linux.sendto:227 → BlockGuardOs.sendto:307 → IoBridge.sendto:542 → PlainDatagramSocketImpl.send:125 → DatagramSocket.send:721 → UdpClient.udpsend:34`）。

## 变体与关联

- 若 App 的 socket 在 native 层建立/收发，Java 层 hook 无输出，应退到 libc `sendto/recvfrom` hook，见 [[mobile-android-frida-libc-sendto-recvfrom-native-socket-capture]]；两张卡是同一抓包目标下的 Java 层与 Native 层互补 hook 点。
- TLS/HTTPS 在 socket 层是密文：改用 BoringSSL `SSL_write/SSL_read` hook 或按 `printJavaStack` 找到的 App 加密函数（AES/RSA 包装）再 hook，参考按报文关键字定位加密函数的路线，见 [[mobile-android-frida-locate-cipher-by-packet-string-log-plaintext]]。
- 上层框架封装（OkHttp/HttpURLConnection）可用同法 hook 其 `Sink/Source.write/read`；协议字段级分析可结合 `hexdump` 与 Java 栈过滤指定线程。
- Android 版本差异：不同 Android 版本 libcore 实现类名/包路径可能变化（如 `libcore.io` 被替换或内部结构调整），hook 前应按目标系统版本重新确认源码与类名。

## 检测与防御

- App 侧检测 Frida：扫描 `/proc/self/maps` 中的 `frida-agent`、`gum-js-loop` 线程名、27042 端口，或做 Java 层 Hook 框架类加载检测；本手法依赖 `-f` spawn 注入，反注入/反调试可提高门槛。
- 对敏感通信改用 native 实现或加固（如 SSL pinning + 自研加密 + native socket），可让 Java 层 hook 拿不到有效数据或只能看到密文。
- 完整性校验与签名校验可发现重打包/Frida 注入环境；企业侧可用 MDM/Play Integrity 判定设备可信度。
- 分析方视角：该手法只读取 socket 层数据，不修改业务逻辑，属于动态分析手段；防御重点是提高注入门槛与让敏感数据不经过可被 Java hook 的边界。
