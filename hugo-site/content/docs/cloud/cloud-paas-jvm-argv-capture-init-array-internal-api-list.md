---
id: cloud-paas-jvm-argv-capture-init-array-internal-api-list
title: 托管 Java 运行时启动参数泄露：native 库 .init_array 构造函数接收 (argc, argv, envp) 抓启动器参数，--api_call_deadline_map 暴露内部服务名单
type: scenario
domain: cloud
path: cloud
technique: jvm-launcher-argv-capture-init-array-constructor
tags:
- cloud
- paas
- java
- jvm
- native
- jni
- init-array
- bugbounty
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1458
  verified_at: '2026-12-21T06:06:30+08:00'
  notes: 已对照原文核对：.init_array 构造函数接收 (argc, argv, envp) 抓启动器参数、--api_call_deadline_map 暴露内部服务名单（app_config_service/blobstore/datastore_v3/logservice/stubby 等 12 项）均与原文代码与输出一致；卡内无原厂商/平台名。
url: /docs/cloud/cloud-paas-jvm-argv-capture-init-array-internal-api-list/
draft: false
kb_aliases:
- init_array 构造函数抓 argv
- JVM 启动参数读取
- api_call_deadline_map
- Java 启动器 命令行 获取
- init_array argc argv envp
- native 库 读 argv
---

## 一句话结论

在托管 Java 运行时里拿不到进程列表/命令行时，可把一个自写 native 库带进 JVM：利用 `.init_array` 初始化函数会被传入 `(argc, argv, envp)` 的时机，把启动器的完整参数抓下来再经 JNI 返回给 Java 层；原文用这招读到 `--api_call_deadline_map`，暴露平台内部服务名单（app_config_service、blobstore、datastore_v3、logservice、stubby 等）。

## 原理

- glibc 在进程启动阶段调用 `.init_array` 段中的初始化函数，并把主程序收到的 `argc/argv/envp` 作为参数传入。把函数放进 `.init_array`（`__attribute__((section(".init_array")))`），就能在 JVM 启动早期拿到 java 启动器的命令行。
- 把 argc/argv 存进全局变量后，由 JNI 导出方法转成 Java 的 `String[]` 返回；在应用里调用即可列出启动参数。
- 为什么有用：托管运行时没有 ps、/proc 受限、应用目录只读；而启动参数是平台内部配置的富矿——原文从中看到 `--api_call_deadline_map=` 后面列着内部服务名及超时：`app_config_service, blobstore, datastore_v3, datastore_v4, file, images, logservice, modules, rdbms, remote_socket, search, stubby`，这些名字正是内部 RPC 可调的服务。
- 原文此前在 `java_runtime_launcher` 二进制里 grep 出大量命令行参数，说明参数面很广；但由于二进制太大难以逐一对应，改用运行时抓 argv。

## 触发条件

- 能在托管环境里加载自定义 native 库（应用自带 .so 且 load 成功），平台未禁 native 库。
- 抓 argv 依赖库在进程启动阶段被加载（`.init_array` 构造函数此时才会收到启动器的 argc/argv）；若只是启动后 `System.loadLibrary`/dlopen 才加载，glibc 一般不会传 argc/argv（需按平台实际加载方式实测，如 LD_PRELOAD/启动器链接）。

## 利用步骤

1. 写一个导入 JNI 导出方法的 C/C++ 共享库，用 `.init_array` 构造函数保存 argc/argv。
2. 把库放进应用并加载（原文是在托管运行时里以 Java 库方式加载），调用方法输出 String[]。
3. 在返回的参数里找平台注入的 flag，重点看 `--api_call_deadline_map=` 之类列出内部服务的项。
4. 把服务名单拿去对照内部 RPC 端点调用（见关联卡）。

## PoC

```c
#include <jni.h>

int argc = -1;
char **argv = NULL;

static void getArgs(int _argc, char **_argv, char **_env) {
  argc = _argc;
  argv = _argv;
}
__attribute__((section(".init_array"))) static void *ctr = (void*) getArgs;

JNIEXPORT jobjectArray JNICALL Java_Args_getArgs(JNIEnv *env, jclass clazz) {
  jobjectArray out = (*env)->NewObjectArray(env, argc,
      (*env)->FindClass(env, "java/lang/String"), NULL);
  for (int i = 0; i < argc; i++)
    (*env)->SetObjectArrayElement(env, out, i, (*env)->NewStringUTF(env, argv[i]));
  return out;
}
```

Java 侧调用（示意）：

```java
System.loadLibrary("args");
String[] a = Args.getArgs();
```

## 变体与关联

- 变体：普通 Linux 有读权限时直接读 `/proc/self/cmdline` 最简单；JVM 内也可试 `ManagementFactory.getRuntimeMXBean().getInputArguments()` 做对照（只覆盖 JVM 选项，是否含平台注入的隐藏参数需实测，原文未用）。
- 关联：[[cloud-paas-remote-api-rpc-http-security-ticket-internal-call]]、[[cloud-paas-rpc-apihost-grpc-stubby-generic-call-hidden-method-oracle]]（用名单里的 stubby 继续做泛调用）、[[cloud-paas-readonly-sandbox-tmp-exec-uploaded-binary]]。
- 边界：加载不了 native 库、或库在 JVM 启动后才 dlopen 时该技巧失效。

## 检测与防御

- 平台侧：白名单限制 native 库/JNI 加载；不要把内部服务名等敏感信息放在 JVM 启动参数里（改为运行时从受鉴权接口拉取）。
- 检测：应用目录出现 .so 并被 loadLibrary；JVM 进程出现非常规 native 库；Java 进程读取自身启动参数的行为（可用审计 hook）。
- 审计：检查托管运行时启动命令里有没有能被租户代码读到的内部配置项。
