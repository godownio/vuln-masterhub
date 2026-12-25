---
id: code-analysis-reverse-linux-proc-pid-mem-python-bytes-string-rewrite
title: 改写运行中 Python 3 进程的 bytes 字符串：/proc/<pid>/maps 枚举全部 rw 段 + /proc/<pid>/mem 原地搜索替换，PyBytesObject 数据 ob_sval 内联在对象地址+0x20（对象在 pymalloc 匿名映射段而非 [heap]/[stack]，id() 直接给对象地址）
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: linux-proc-pid-mem-python-bytes-object-string-rewrite
tags:
- linux
- procfs
- proc-pid-mem
- proc-pid-maps
- process-memory
- python
- cpython
- pybytesobject
- memory-patch
- ctypes
- pymalloc
- in-memory-tamper
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1450
  verified_at: '2026-12-21T02:54:01+08:00'
  notes: 已对照原文（无图片）核对：先只扫 [heap] 替换到副本但输出不变、扫 [stack] 找不到；id() 返回对象地址并落在匿名 rw-p 段（7f343f000000-7f343f1b6000 一带，非 [heap]/[stack]）；PyBytesObject 布局 ob_sval 内联、64 位对象+0x20（实测 0x…210→0x…230）、ob_size 与尾 00；ctypes 加载打印 ob_size/ob_sval 的 C 动态库；rw_all.py 遍历全部 rw 段 seek/read/find/write 替换并观察输出变化，均与原文一致；文中将 堆外如何分配 留作悬念，卡片以 pymalloc/匿名 mmap 补足为原理说明，属技术补全；与 C 堆串卡为同原语不同场景（对象/段/定位方法不同），并列保留；未复跑。
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-proc-pid-mem-python-bytes-string-rewrite/
draft: false
kb_aliases:
- /proc/pid/mem 改写 Python 字符串
- /proc/pid/maps 全内存搜索替换
- PyBytesObject ob_sval 偏移 0x20
- id() 对象地址 内存 定位
- CPython bytes 对象 内存布局
- pymalloc 匿名映射段 字符串
- rw_all 全可读写段 替换字符串
- ctypes py_object 读取 PyBytesObject
---

## 一句话结论

目标为 CPython（Python 3）进程、攻击者拥有同 UID 或 root/CAP_SYS_PTRACE 权限时，读取 `/proc/<pid>/maps` 枚举所有 `rw` 内存段，再用 `/proc/<pid>/mem` 在每段里搜索 ASCII 字符串并原地覆写，即可改写运行中进程的 bytes 对象内容；关键前提是：CPython 把 bytes 的数据 `ob_sval` 内联在对象头之后（64 位下 = 对象地址 + 0x20），对象由 pymalloc 经匿名 mmap 分配，在 maps 里是无路径名的 `rw-p` 段而不是 `[heap]`/`[stack]`，且 `id(obj)` 直接返回对象地址——只搜 `[heap]`/`[stack]` 或只搜堆都找不到真正被打印的那一份字符串。

## 原理

- **`/proc/<pid>/maps` 与 `/proc/<pid>/mem`**：maps 每行给出 `start-end perms offset dev inode pathname`，只保留权限位以 `rw` 开头的段（`perm[0]=='r' and perm[1]=='w'`）作为可写候选。mem 是进程整个虚拟地址空间的按字节视图：`seek(start)` 后 `read(end-start)` 即读出该段，`seek(start+off)` 后 `write` 即原地改写。文中脚本用 `sudo` 运行，说明需要 root（或与目标同 UID 且通过内核对 `/proc/<pid>/mem` 的 ptrace 访问检查）。
- **为什么 `[heap]`/`[stack]` 搜不到**：
  - CPython 对象从不在栈上分配（`object.h` 注释：Objects are never allocated statically or on the stack），所以 `[stack]` 里没有。
  - CPython 的 pymalloc 分配器用 mmap 拿 arena，映射在 maps 中表现为无路径名的匿名 `rw-p` 段，位于共享库附近的高地址（示例中为 `7f343f000000-7f343f1b6000`），不在 brk 管理的 `[heap]` 里。
  - `[heap]` 里确实能搜到一份同名字符串（前一手法用只扫 `[heap]` 的脚本找到并替换过它），但那是别的副本（例如解释器读入的脚本源码缓冲），改完进程再次打印仍是原值；只有把匿名段里那一份也改掉，输出才变化。所以必须扫全部 rw 段。
- **PyBytesObject 布局（`bytesobject.h`）**：
  ```c
  typedef struct {
      PyObject_VAR_HEAD      /* ob_refcnt, ob_type, ob_size */
      Py_hash_t ob_shash;    /* 缓存的 hash，未计算过为 -1 */
      char ob_sval[1];       /* 字符串本体内联，ob_sval[ob_size] == 0 */
  } PyBytesObject;
  ```
  64 位下 `ob_refcnt`/`ob_type`/`ob_size`/`ob_shash` 各 8 字节，共 0x20 字节，因此 `ob_sval` 位于对象地址 + 0x20（实测对象 `0x…210`、数据 `0x…230`）；32 位按同字段宽度为 +0x10。`ob_size` 是长度，`ob_sval[ob_size] == 0`。
- **`id()` 给对象地址**：CPython 的 `id(obj)` 返回对象在内存中的地址（非 CPython 实现语义不同）。能在目标进程内执行代码时可直接 `id(s) + 0x20` 算出数据地址，省去盲搜；外部只有 PID 时只能按内容在全部 rw 段里搜。
- **原地替换约束**：bytes 在语言层不可变，这里是不顾语义直接改内存；替换串长度必须与原串相同（`ob_size` 不变、尾部 NUL 留在原位），否则会覆盖相邻对象。文中把 9 字节示例串换成同样 9 字节的新串，换后 `ob_size` 仍为 9、数据变为新串 + `00`。
- **核验布局的 ctypes 手法**：把一小段 C 源码按 `Python.h` 编译成动态库，导出 `void print_python_bytes(PyObject *p)`，内部把 `PyObject*` 强转为 `PyBytesObject*` 后打印对象地址、`ob_size`、`ob_sval` 地址与字节；Python 侧 `ctypes.CDLL` 加载、`argtypes = [ctypes.py_object]`、直接传入对象即可调用。用于确认 +0x20 偏移，不是利用必需。

## 触发条件

- 可读 `/proc/<pid>/maps` 并以读写方式打开 `/proc/<pid>/mem`：与目标同 UID，或 root / CAP_SYS_PTRACE；YAMA `ptrace_scope` 不拦截（0，或 1 且为父子/已声明调试关系）；目标未设 `PR_SET_DUMPABLE=0`。
- 目标为 CPython 3 进程，待改内容以 bytes 对象存在于内存中（如 `b"..."` 字面量、运行期读入的 flag/令牌/口令/许可证串）；只有 `str`（PyUnicodeObject）时布局不同，不适用本卡的 `ob_sval` 偏移。
- 已知原串（可按 ASCII 搜索）；替换串与原串等长。
- 该路径不建立 ptrace 关系，不触发调试器痕迹；写入成功要靠目标进程随后对同一对象的使用（打印/比较/判断）来观察。

## 利用步骤

1. 拿到目标 PID（`ps aux | grep <script>`）。
2. 读 `/proc/<pid>/maps`，只保留 `rw` 权限的段（跳过 `r-xp` 代码段与只读段），解析每段 start/end。
3. 以 `rb+` 打开 `/proc/<pid>/mem`（不能用 `wb`，会截断）。
4. 对每个 rw 段：`seek(start)`、`read(end-start)`，在缓冲区里 `find` 原串的 ASCII 字节；每命中一次就 `seek(start+off)`、`write(替换串)`、`flush`，继续找下一处（对每段找全部命中）。
5. 能在目标进程内执行代码时：`addr = id(s)` 取对象地址，数据地址 = `addr + 0x20`（64 位 CPython），可据此精确写入或校验；用 ctypes 小动态库打印 `ob_size`/`ob_sval` 地址确认布局。
6. 让目标继续执行（文中是按下回车），观察输出已变为替换串，且对象 `ob_size` 仍为 9、尾部 `00` 保持，说明改写位置正确。

## PoC

```python
#!/usr/bin/env python3
# 用法: rw_all.py <pid> <原串> <等长替换串>
import sys

pid, old, new = int(sys.argv[1]), sys.argv[2].encode("ascii"), sys.argv[3].encode("ascii")
assert len(old) == len(new), "in-place rewrite needs equal length"

with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb+") as mem:
    for line in maps:
        cols = line.split()
        start, end = (int(x, 16) for x in cols[0].split("-"))
        perm = cols[1]
        if perm[0] != "r" or perm[1] != "w":
            continue                       # 只处理可读写段
        mem.seek(start)
        region = mem.read(end - start)
        off = region.find(old)
        while off != -1:
            mem.seek(start + off)
            mem.write(new); mem.flush()    # 原地覆写同长度字节
            print(f"[+] patched {start + off:#x}")
            off = region.find(old, off + len(old))
```

```python
# target.py —— 自建验证目标
import sys
s = b"secretkey"      # 9 字节
print(s)
sys.stdin.read(1)     # 等待一个输入字符
print(s)              # 改写后这里打印新串
```

```bash
sudo python3 rw_all.py <pid> secretkey "PATCHED!!"
# 目标按回车后输出 b'PATCHED!!'
```

定位与核验（Python 3.4 x86_64 实测：对象 0x…210、数据 0x…230，差 0x20）：

```python
import ctypes
s = b"secretkey"
print(hex(id(s)))                 # 对象地址；数据在 id(s) + 0x20
```

```c
/* bytes.c：gcc -shared -fPIC -I/usr/include/python3.4 bytes.c -o libPython.so */
#include "Python.h"
void print_python_bytes(PyObject *p) {
    PyBytesObject *s = (PyBytesObject *)p;
    if (s && PyBytes_Check(s))
        printf("obj=%p size=%ld data=%p\n", (void *)s, (long)s->ob_base.ob_size, (void *)s->ob_sval);
}
```

```python
lib = ctypes.CDLL("./libPython.so")
lib.print_python_bytes.argtypes = [ctypes.py_object]
lib.print_python_bytes(s)         # obj=0x…210 size=9 data=0x…230
```

## 变体与关联

- **变体：进程内用 id() 直算地址**：`id(s) + 0x20` 即 `ob_sval` 地址，一次定位无需全段扫描；但地址受 ASLR 影响每次运行都变，不能写死跨进程复用。
- **变体：C 字符串场景**：同一套 maps+mem 手法，目标是 C 程序时字符串通常在 `[heap]`/`[stack]`，只扫这两段即可命中；Python 才需要扩到全部 rw 段并理解对象头。
- **边界：str 对象不适用**：`str` 是 PyUnicodeObject，按 PEP 393 有独立的 kind/data 布局，字符不保证以 ASCII 内联在对象头后，本卡 `ob_sval` 偏移只对 `bytes` 成立。
- **边界：等长约束**：写长于原串会越界破坏相邻对象（`ob_size` 与尾 NUL 也会失配）；要么只做等长替换，要么先按布局改 `ob_size`/数据指针。
- **关联原语**：`/proc/<pid>/mem` 作为无 ptrace 的任意内存读写入口，已有用于无 ptrace GOT 劫持（改 puts GOT 指向注入 shellcode）、覆写 `r-xp` 代码段注入 exit(0) shellcode、`/proc/self/mem` 改 .rodata 硬编码字符串绕过路径黑名单等写场景；读方向则有任意文件读取场景下按 `/proc/self/maps` 遍历 `/proc/self/mem` 扫运行时 SECRET_KEY、PHP 进程内恢复隐藏变量等。本卡补充的是「Python 对象布局 + 全 rw 段就地替换」这一数据面写法。
- **关联知识**：CPython 对象头 `ob_refcnt`/`ob_type` 的通用展开，以及 `PyLongObject`/`PyUnicodeObject` 布局识别（pyd 逆向等场景），与 `PyBytesObject` 同源。

## 检测与防御

- **可观测性**：该手法不建立 ptrace 关系，`TracerPid` 不变化、无断点/注入痕迹；审计主要靠监控 `/proc/*/mem` 的 open/write（auditd、eBPF、LSM hook `ptrace_may_access` 与 mem write 路径），以及进程自身对关键字符串/对象的完整性校验（周期性比对内存值与预期 hash）。
- **权限收紧**：YAMA `ptrace_scope=2`（仅 CAP_SYS_PTRACE）或 3；敏感进程 `prctl(PR_SET_DUMPABLE, 0)`；用不同 UID 隔离；SELinux/AppArmor 限制跨进程访问 `/proc/<pid>/mem`；容器内去掉 CAP_SYS_PTRACE 并最小化 `/proc` 暴露。
- **设计上**：不要把敏感值长期以明文 bytes 留在被测进程内存里；关键判定放在独立进程/签名校验之上，内存值与磁盘/配置不一致时按失败处理而不是继续信任内存中的值。
