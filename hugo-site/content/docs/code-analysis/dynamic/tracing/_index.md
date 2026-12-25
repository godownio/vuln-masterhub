---
title: 跟踪
weight: 1
---

# 跟踪

## 这层是什么

系统调用、API、指令级跟踪。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [DongTai IAST 误报定位：污点 hash 碰撞把常量标成可控，先回溯 source 节点](code-analysis-dynamic-tracing-iast-taint-hash-collision-false-positive-triage/) | verified | medium | 2026-11-07 |
| [eBPF 协议栈透视：起点函数+线程ID把数据包绑定到内核函数调用链](code-analysis-dynamic-tracing-ebpf-protocol-stack-packet-callchain/) | verified | medium | 2026-11-07 |
| [ETW Hook 内核级 syscall 监控：替换 HalPrivateDispatchTable.HalCollectPmcCounters，栈上改写 SSDT 调用地址](code-analysis-dynamic-tracing-etw-hook-haldispatch-pmc-syscall-monitor/) | verified | medium | 2026-11-07 |
| [ftrace function_graph 定位 syscall 内核错误返回点：strace→函数图追踪→gdb 断点](code-analysis-dynamic-tracing-ftrace-function-graph-syscall-error-locate/) | verified | high | 2026-11-05 |
| [PHP 扩展 HOOK PHP_FUNCTION：function_table 中把 system 改名 hook_system 保存原函数指针、删除 system 条目，外界调用 system() 时进入 hook_system，用 zend_parse_parameters 取参判定后恢复原函数指针正常执行](code-analysis-dynamic-tracing-php-extension-function-table-rename-hook/) | verified | medium | 2026-12-20 |
| [PHP 灰盒扫描 FCALL Hook：扩展用 zend_set_user_opcode_handler 挂 ZEND_DO_FCALL/DO_FCALL_BY_NAME，从 EG(argument_stack) 按 extended_value 取全部实参，Fuzz 注入的特殊字符/内网 URL canary 原样抵达危险函数即判 SQLi/SSRF](code-analysis-dynamic-tracing-php-extension-fcall-hook-greybox-canary/) | verified | medium | 2026-12-20 |
| [Python 动态审计插桩：把标准库模块副本放进 PYTHONPATH 高优先级目录，在副本里 imp.find_module/load_module 取回原模块并用 _InstallFcnHook 包装危险函数，把 os.system/subprocess.check_call/pickle/jinja2 的入参写日志](code-analysis-dynamic-tracing-python-path-module-hijack-fcn-hook-args-log/) | verified | high | 2026-12-20 |
| [Timeplayer 记录重放 + 符号化污点分析：在离线指令流上以 ControlCode 为污点源求解驱动校验约束](code-analysis-dynamic-tracing-timeplayer-symbolic-taint-driver-controlcode/) | verified | medium | 2026-11-10 |
| [Unicorn 仿真 Linux shellcode 并 hook int 0x80：按 eax/ebx/ecx/edx 还原系统调用序列与字符串参数，快速判定 shellcode 行为](code-analysis-dynamic-tracing-unicorn-int80-hook-shellcode-syscall-trace/) | verified | high | 2026-12-13 |
| [内核页缓存写原语动态验证：GDB 在 copy_page_to_iter_pipe 保存 struct page，在 pipe_write 对比 buf->page 确认写入同一页](code-analysis-dynamic-tracing-kernel-gdb-struct-page-splice-tracking/) | verified | high | 2026-11-14 |
| [动态代码审计的 SQL 观测：开 MySQL general_log / PostgreSQL log_statement='all'，Burp 发 SQLi 畸形数据后 tail -f 日志 | grep ERROR，用 syntax error 快速定位注入点](code-analysis-dynamic-tracing-db-general-log-grep-error-sqli-discovery/) | verified | medium | 2026-12-20 |
| [动态代码审计的文件操作观测：auditctl 配 PATH/SYSCALL 排除规则、execve key 与 pid 过滤，对 web api 发目录跳转畸形数据，从 audit.log 的 PATH 记录 name 字段看任意文件读/写/创建/删除](code-analysis-dynamic-tracing-auditd-path-rule-file-op-audit/) | verified | high | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
