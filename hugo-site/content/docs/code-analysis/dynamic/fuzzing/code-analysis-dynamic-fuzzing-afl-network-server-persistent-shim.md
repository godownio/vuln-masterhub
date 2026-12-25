---
id: code-analysis-dynamic-fuzzing-afl-network-server-persistent-shim
title: AFL persistent 模式改造网络服务：stdin→socket 注入与 SIGSTOP 同步的三段 shim
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: afl-network-server-persistent-stdin-socket-shim
tags:
- afl
- fuzzing
- persistent
- network-server
- harness
- sigstop
- stdin
- socket
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V922
  verified_at: '2026-11-17T19:36:59+08:00'
  notes: 已对照原文全文（无图）核对：三段 shim 源码、KNOT_AFL_* 环境变量、udp-handler.c/udp_master 路径、afl-cmin/afl-fuzz 命令、SIGSTOP 同步均与原文一致；原文 '控制以下两点' 实列三点（含每轮状态重置），卡片按三点表述正确。卡片将 AFL_PERSISTENT/KNOT_AFL_CMIN 作为 shim 自定义开关，未误写为 AFL 官方变量。Shim2 条件省略原文的 KNOT_AFL_STDIN（等价简化）。未实测编译/fuzz。
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-afl-network-server-persistent-shim/
draft: false
kb_aliases:
- AFL fuzz 网络服务
- persistent mode server fuzz
- 进程内模糊测试改造 server
- Knot DNS AFL 改造
- 三段 shim
---

## 一句话结论

对启动慢、通过 socket 通信的 server，不必另写只覆盖局部函数的 harness：在 server 主处理循环里插入三段 shim（循环前准备好注入用的 socket 与缓冲区；每轮从 stdin 读 fuzz 用例并 sendto 到 server 自己的监听地址；本轮处理完后 raise(SIGSTOP) 通知 fuzzer），配合 afl-clang-fast 编译与 forkserver/persistent 机制，即可让 AFL 在一次 fork 出的常驻进程内反复注入用例，省掉每个用例的 execve 与 server 初始化开销。

## 原理

- AFL 的基础工作方式是每个用例 execve 一次目标、从 stdin/文件读输入；server 启动和初始化耗时长，这种模式吞吐极低。
- forkserver 用 fork+copy-on-write 省掉 execve 和动态链接开销，但每个用例仍要 fork 并重新走一遍初始化。
- persistent（进程内）模糊测试把用例直接喂给一个长生命周期进程，在同一进程里循环调用待测 API；AFL 通过目标主动 SIGSTOP 得知本轮处理完成，父进程恢复后目标从断点继续下一轮。
- server 的天然结构就是 `while(go){ req=get_request(); process(req); }`，与 persistent 循环同构；把 get_request 替换为“从 stdin 读用例并 sendto 到 server 自身监听地址”，让用例走完整的 socket 收包→协议解析→业务处理路径，每轮处理完 raise(SIGSTOP)。这样既保留了 server 的真实处理路径（覆盖率高于局部函数 harness），又只 fork 一次。
- 代价与前提：server 每轮必须能把状态重置到接近初始状态（多数 server 处理完请求本来就会重置）；存在内存泄漏或会拖垮进程的 DoS 型缺陷时，长时间复用进程会导致 fuzz 失稳或误报；因此要求每轮清理缓冲区并在必要时重启，且最好配合 ASAN 使用。

## 触发条件

- 拥有 server 源码并可用 afl-clang-fast 等插桩编译器重新编译。
- server 中有明确的收包处理循环，可在循环前后插入 shim（UDP/TCP 均可，原文以 Knot DNS 的 UDP 处理循环为例）。
- 授权测试；fuzz 环境应限制内存与超时，避免泄漏把进程拖死。

## 利用步骤

1. 定位主循环：例如 Knot DNS `src/knot/server/udp-handler.c` 的 `udp_master`，循环体为 fdset_poll → udp_recv → udp_handle → udp_send。
2. Shim1（循环前）：定义输入缓冲区、目标 sockaddr（IP/端口可用环境变量配置，默认本机监听地址）、以及用于发送的 socket；必要时取 server 自身监听 fd 或另建客户端 socket。
3. Shim2（每轮开头）：memset 缓冲区，read(0, buf, N) 读取 fuzz 用例，sendto 到 server 监听地址；随后正常进入 get_request/process。
4. Shim3（每轮结尾）：若开启 persistent 开关，raise(SIGSTOP) 让 fuzzer 感知本轮结束并取回崩溃信息；cmin 模式则 exit(0) 以便只跑一遍。
5. 用宏（如 -DKNOT_AFL_PERSISTENT_SHIM）包住三段 shim，按正常方式编译 server。
6. 先用 afl-cmin 在 shim 模式下最小化种子语料，再以 persistent 开关运行 afl-fuzz。

## PoC

```c
/* Shim1：主循环前 */
#ifdef KNOT_AFL_PERSISTENT_SHIM
size_t insize;
struct sockaddr_in servaddr;
int udp_socket;
char *ip = getenv("KNOT_AFL_DEST_IP");
char *port = getenv("KNOT_AFL_DEST_PORT");
servaddr.sin_family = AF_INET;
servaddr.sin_addr.s_addr = inet_addr(ip ? ip : "127.0.0.1");
servaddr.sin_port = htons(port ? strtol(port, NULL, 10) : 9090);
char buf[5120];
#endif

/* Shim2：每轮循环开头，从 stdin 取用例注入 server 自身 */
#ifdef KNOT_AFL_PERSISTENT_SHIM
if (getenv("AFL_PERSISTENT") || getenv("KNOT_AFL_CMIN")) {
    memset(buf, 0, sizeof(buf));
    insize = read(0, buf, sizeof(buf));
    udp_socket = handler->server->ifaces->fd_udp[0];
    sendto(udp_socket, buf, insize, 0, (struct sockaddr *)&servaddr, sizeof(servaddr));
}
#endif

/* Shim3：本轮处理完成后通知 fuzzer */
#ifdef KNOT_AFL_PERSISTENT_SHIM
if (getenv("AFL_PERSISTENT")) {
    raise(SIGSTOP);
} else if (getenv("KNOT_AFL_CMIN")) {
    exit(0);
}
#endif
```

```bash
# 编译
CC=~/afl/afl-clang-fast CFLAGS='-DKNOT_AFL_PERSISTENT_SHIM' ./configure --disable-shared && make
# 最小化语料
KNOT_AFL_CMIN=1 ~/afl/afl-cmin -i in -o cmin -- ./src/knotd -c my_config.conf
# persistent 模式 fuzz
AFL_PERSISTENT=1 ~/afl/afl-fuzz -i cmin -o out -- ./src/knotd -c my_config.conf
```

## 变体与关联

- TCP server：同理在 accept/recv 循环注入，Shim3 放在请求处理结束处；注意连接状态要每轮重建。
- 更彻底的做法是重写 recv/accept 从 stdin 取数据（Knot DNS 自带的 knotd_wrap），或直接为协议解析库写 `__AFL_LOOP` harness；前者覆盖更全，后者更稳定、状态更简单。
- 与本目录 AFL runtime 卡的关系：本卡讲“如何把一个网络 server 改造成可 persistent 的目标”，runtime 卡讲 `__AFL_LOOP`/SIGSTOP/forkserver 的底层实现，二者互补。
- 无源码时改用 AFL 的 qemu 模式或网络协议感知 fuzzer（如 boofuzz），但吞吐与覆盖不可同日而语。

## 检测与防御

- 工程侧：每轮显式重置缓冲区与全局状态，否则命中的 crash 可能来自 harness 自身；配合 ASAN/UBSAN 与超时控制，发现内存泄漏立即重启进程，避免把资源耗尽误判为目标漏洞。
- 结果侧：对 crash 去重并回到非 persistent 模式复现，确认可稳定触发后再定级。
- 防守视角：网络服务正是持久化模糊测试的高价值目标，协议解析、长度字段与嵌套结构是常见缺陷点；服务实现应对输入做严格长度/边界校验，并定期用同类 fuzz 流程自查。
