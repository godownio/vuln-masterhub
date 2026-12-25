---
id: code-analysis-dynamic-fuzzing-afl-network-helper-proxy-shm
title: AFL 驱动辅助代理程序 fuzz 常驻网络服务：继承 __AFL_SHM_ID 共享覆盖率、不改目标源码
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: afl-helper-proxy-network-service-shm-coverage
tags:
- afl
- fuzzing
- network-server
- harness
- shared-memory
- helper
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V959
  verified_at: '2026-11-18T07:07:46+08:00'
  notes: 已对照原文与图01核对：AFL启动辅助程序→继承__AFL_SHM_ID→未启动则拉起插桩目标→每轮读stdin发包→无响应时代理crash的链路与原文一致；与既有 persistent-shim 卡（改源码三段shim+SIGSTOP）机制不同，dedup 判 related/new 成立；卡片PoC为示意性最小代理（原文仅外链实现），已标注'示意'。未实测编译/fuzz。
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-afl-network-helper-proxy-shm/
draft: false
kb_aliases:
- AFLnw
- AFL fuzz 网络服务辅助程序
- AFL 辅助程序代理发包
- 不改源码 fuzz 网络服务
- __AFL_SHM_ID 覆盖率共享
---

## 一句话结论

既不修改 AFL、也不修改目标网络服务源码，而是让 AFL 启动一个辅助代理程序：代理把 stdin 收到的 fuzz 用例通过 socket 发给常驻的插桩网络服务，并依靠继承的 `__AFL_SHM_ID` 环境变量让目标把覆盖率写入同一块 AFL 共享内存；目标无响应时代理主动 crash，AFL 即把当前输入记为 crash。网络服务只启动一次，达到类似 persistent mode 的效果。

## 原理

- AFL 读取覆盖率依赖共享内存：AFL 启动目标前创建共享内存并设置 `__AFL_SHM_ID` 环境变量，插桩代码在进程启动时 attach 该共享内存并写入覆盖位图。
- 关键点是环境变量可继承：AFL 启动的辅助程序天然持有 `__AFL_SHM_ID`；辅助程序再启动（或复用它启动的）网络服务时，环境变量被传递给网络服务，因此单独插桩编译的服务进程也会把覆盖率写进同一块 SHM——AFL 无需直接 exec 目标即可收到它的覆盖率反馈。
- 绕开两难：hook libc socket（preeny/socket_fuzzing LD_PRELOAD）在 nginx 这类常驻监听程序上不通用；修改 AFL（aflnet）移植成本高；改目标源码又需要深度定制。代理方案把“输入投递”放在独立进程里完成，目标无需任何改动。
- 常驻收益：网络服务启动慢且持续监听，AFL 每个用例重新 exec 目标吞吐极低；代理方案中服务始终存活，每个用例只需发包与收响应，省掉初始化开销。
- 存活判定即 crash 判定：代理每轮发包后检查响应与服务状态，服务失去响应时让代理自身崩溃（abort/段错误），AFL 据此把触发挂死的输入保存为 crash，从而把“服务被 fuzz 到不响应”这类问题也纳入结果。

## 触发条件

- 目标为持续监听、启动较慢的网络服务（TCP/UDP），且能用 AFL 插桩编译器编译（覆盖率需要插桩）。
- 允许在测试机同时运行代理与目标服务，代理能探测/启动目标，且二者共享同一环境变量空间。
- 目标服务地址、启动命令等由代理参数或环境变量配置；无需目标源码，也无需修改 AFL。

## 利用步骤

1. 用 afl-clang-fast/afl-gcc 插桩编译目标网络服务（保留其正常启动方式）。
2. 编写代理程序（同样用 AFL 编译以提供 forkserver）：启动时探测目标端口或 PID，未运行则 fork/exec 启动目标，使 `__AFL_SHM_ID` 被目标继承。
3. 每轮从 stdin 读取一个用例，通过 TCP/UDP 发送给目标监听地址，读取响应。
4. 响应超时或连接失败时，代理 `abort()` 自杀，AFL 记录当前输入为 crash；正常收到响应则退出 0。
5. `afl-fuzz -i seeds -o out -- ./proxy <target_addr>` 运行；种子按协议构造，代理会自动把字节流原样投递。

## PoC

```c
/* 最小代理示意（UDP）：由 AFL 启动，目标服务此前已由代理或外部启动并继承 __AFL_SHM_ID */
int main(int argc, char **argv) {
    char buf[4096];
    struct sockaddr_in srv = { .sin_family = AF_INET,
        .sin_port = htons(atoi(argv[2])) };
    inet_aton(argv[1], &srv.sin_addr);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    /* 若目标未启动：system(".../server &")，环境变量 __AFL_SHM_ID 自动继承 */
    ssize_t n = read(0, buf, sizeof(buf));
    sendto(fd, buf, n, 0, (struct sockaddr *)&srv, sizeof(srv));
    /* 等响应，超时说明服务被挂死：自杀让 AFL 记为 crash */
    struct timeval tv = { .tv_sec = 2 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char rsp[4096];
    if (recv(fd, rsp, sizeof(rsp), 0) <= 0) abort();
    return 0;
}
```

## 变体与关联

- `LD_PRELOAD` hook libc socket（AFLplusplus `utils/socket_fuzzing`、preeny）：同样不改目标，但把 socket 调用重定向到 stdin/stdout，遇到常驻、多连接程序不一定通用。
- 修改 AFL 支持网络收发（aflnet）：能识别请求/响应结构、做协议有状态变异，但分支移植成本高且通常仍需为目标做适配。
- 在服务主循环插 shim 做源码级 persistent（SIGSTOP 同步）见 [[code-analysis-dynamic-fuzzing-afl-network-server-persistent-shim]]：覆盖路径最真实，但要求改目标源码。
- 目标自带 fuzz 入口（如 bind9 的 fuzz 目录）：直接调用解析函数、拿 stdin，最稳定但需定制开发。

## 检测与防御

- 工程侧：代理需为每个用例重置/重建连接（TCP 注意四次挥手与状态），并设响应超时；对多连接/有状态协议，代理的简化投递可能漏掉跨请求状态缺陷。
- 结果侧：代理自身崩溃不等于目标崩溃，需保留“服务是否仍存活”的判定与日志，复现时回到直连模式确认目标是真挂死/真崩溃，避免把 harness 缺陷当漏洞。
- 防守视角：该技巧说明常驻网络服务的协议解析路径可直接被高吞吐 fuzz；服务实现应严格校验长度/边界并设置超时与连接数限制，防止单个恶意请求把服务拖入无响应状态。
