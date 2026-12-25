---
id: ctf-pwn-docker-pid-host-gdbserver-attach-host-gdb-debug
title: Docker 内 pwn 程序无缝调试：--pid=host + SYS_PTRACE 下容器内 gdbserver attach，宿主机 gdb target remote 与 pwntools remote 联动
type: scenario
domain: ctf
path: ctf/pwn
technique: docker-gdbserver-attach-host-gdb-pwntools
tags:
- ctf
- pwn
- docker
- gdbserver
- gdb
- pwntools
- debugging
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1020
  verified_at: '2026-12-10T02:52:41+08:00'
  notes: 已对照原文与图01核对：Dockerfile(ubuntu:20.04+socat/gdb/gdbserver/gcc+run.sh TCP-LISTEN:9999+EXPOSE 9999 10000)、docker run -p 9999:9999 -p 10000:10000 --pid=host --cap-add=SYS_PTRACE、docker cp、容器内run.sh、gdbserver :10000 --attach PID与宿主机gdb target remote 127.0.0.1:10000、pwntools get_pid(ps -a)/gdbremote弹出两终端/pause后先下断点再c，均与原文一致；图01为gdb attach pid=8671调试画面；无sources/URL；路径ctf/pwn合法；未实测调试流程
url: /docs/ctf/pwn/ctf-pwn-docker-pid-host-gdbserver-attach-host-gdb-debug/
draft: false
kb_aliases:
- docker 内调试 pwn
- gdbserver attach docker
- pwntools 联动 gdb 调 docker
- SYS_PTRACE pid host 调试
- 宿主机 gdb target remote
---

## 一句话结论

当 pwn 题需要目标编译时的原生环境（特定 glibc/C++ 库，patchELF 难覆盖）时，可把程序和 gdb/gdbserver 一起放进 Docker：容器用 `--pid=host --cap-add=SYS_PTRACE` 启动、`socat` 把程序暴露到端口，exp 里先 `remote` 连上，再在容器内 `gdbserver :10000 --attach <pid>`、宿主机 `gdb -ex "target remote 127.0.0.1:10000"` 远程调试，配合 `pause()` 在断点处对齐——效果与本地 `gdb.attach()` 基本一致，且宿主机无需装 pwngdb 等插件。

## 原理

- **为什么用容器**：pwn 程序依赖编译环境的 glibc/libstdc++ 等库，宿主机版本不同会导致偏移/行为差异；patchELF 换 libc 对 C++/多库依赖力不从心。容器直接提供与题目一致的原生环境。
- **为什么能跨容器 attach**：默认 Docker 有独立 PID 命名空间，宿主机看不到容器进程；`--pid=host` 让容器共享宿主机 PID 命名空间（双方 PID 一致），`--cap-add=SYS_PTRACE` 授予 ptrace 权限，gdbserver 才能在容器内 attach 目标进程。
- **端口暴露**：容器内 `/tmp/run.sh` 用 `socat TCP-LISTEN:9999,fork,reuseaddr EXEC:./pwn` 把程序挂到 9999；exp 通过 `remote("127.0.0.1", 9999)` 正常交互。
- **远程调试链路**：容器内 `gdbserver :10000 --attach <pid>` 监听 10000（启动时用 `-p 10000:10000` 暴露）；宿主机 `gdb -ex "target remote 127.0.0.1:10000"` 连接后即可下断点、读内存、单步，与本地 gdb 体验一致。
- **时序关键**：pwntools 的 `pause()` 会阻塞 exp，必须先在 gdb 里下好断点（如 `b *0x...`）再 `c`，让 exp 继续运行，否则程序可能已跑过目标位置；脚本结束时 gdb 窗口随之关闭，可重跑。
- **对比 pipe+tmux 方案**：pipe 有阻塞特性（先输入才能输出）导致交互不顺畅；本方案两个独立终端窗口（gdbserver / gdb）由脚本自动拉起，无需在容器内重复安装 pwn 环境与插件。

## 触发条件

- CTF/本地调试场景：已有 Docker 与基础 pwn 环境（pwntools、gdb），需要目标编译环境的 pwn 程序。
- 容器以 `--pid=host --cap-add=SYS_PTRACE` 运行，并暴露程序端口与 gdbserver 端口（如 9999/10000）。
- 宿主机可执行 `docker exec` 与 `gnome-terminal`（或等价终端启动方式）；跨架构时需另配 qemu-user。
- 仅用于授权/本地环境，调试端口不可暴露到公网。

## 利用步骤

1. 写 Dockerfile：以目标发行版镜像为基（如 ubuntu:20.04），安装 `socat gdb gdbserver gcc`，生成 `/tmp/run.sh`（`socat TCP-LISTEN:9999,fork,reuseaddr EXEC:./pwn`），`EXPOSE 9999 10000`。
2. `docker build -t pwn-box-20.04 .`；`docker run -it --name pwn-box-20.04 -p 9999:9999 -p 10000:10000 --pid=host --cap-add=SYS_PTRACE pwn-box-20.04 /bin/bash`。
3. `docker cp ./pwn pwn-box-20.04:/tmp/`，在容器内 `/tmp` 执行 `./run.sh` 启动服务。
4. exp 中定义 `get_pid()`（`ps -a` 找目标进程 PID）与 `gdbremote()`（`docker exec -it <容器> gdbserver :10000 --attach <pid>` + 宿主机 `gdb -ex "target remote 127.0.0.1:10000"`，两者各弹一个终端）。
5. exp 里 `p = remote("127.0.0.1", 9999)`，调用 `gdbremote(get_pid("pwn"))` 后 `pause()`；在 gdb 里 `b *0x???` 再 `c`，随后让 exp 继续。
6. 完成调试后在 gdb `Ctrl+D` 退出，两个窗口关闭，可重跑脚本迭代。

## PoC

```dockerfile
FROM ubuntu:20.04
RUN apt-get update && apt-get install -y socat gdb gdbserver vim gcc
RUN echo 'socat TCP-LISTEN:9999,fork,reuseaddr EXEC:./pwn' > /tmp/run.sh && chmod +x /tmp/run.sh
EXPOSE 9999 10000
CMD ["/bin/bash"]
```

```bash
docker build -t pwn-box-20.04 .
docker run -it --name pwn-box-20.04 -p 9999:9999 -p 10000:10000 \
  --pid=host --cap-add=SYS_PTRACE pwn-box-20.04 /bin/bash
docker cp ./pwn pwn-box-20.04:/tmp/
```

```python
import subprocess, os
from pwn import *

def get_pid(process_name):
    out = subprocess.check_output(['ps', '-a']).decode()
    for line in out.splitlines():
        if process_name in line:
            pid = line.split()[0]
            if pid.isdigit():
                return pid

def gdbremote(pid, name='pwn-box-20.04', port='10000', ip='127.0.0.1'):
    os.system(f'gnome-terminal -- bash -c "docker exec -it {name} gdbserver :{port} --attach {pid}"')
    os.system(f'gnome-terminal -- bash -c "gdb -ex \\"target remote {ip}:{port}\\""')

p = remote("127.0.0.1", 9999)
gdbremote(get_pid("pwn"))
pause()          # 在 gdb 里下断点并 c 之后再继续
# ... exp ...
p.interactive()
```

## 变体与关联

- 变体：无图形终端时用 `tmux`/`screen` 代替 `gnome-terminal`，或让 gdbserver 监听 0.0.0.0 从另一台机器连接（仅限内网/本地）。
- 变体：跨架构（MIPS/ARM）时容器内改用 `qemu-user`/`gdbserver` 对应架构版本，或直接用 qemu-system 起完整系统。
- 关联：[[code-analysis-reverse-firmware-qemu-system-mipsel-router-httpd]]（qemu-system 仿真路由器 httpd 的调试环境）；固件/异构调试可参考 [[binary-pwn-stack-mips-hedwig-cgi-uid-rop]] 的 qemu 使用。
- 边界：`--pid=host` 与 `SYS_PTRACE` 属高权限配置，仅限本地 CTF；生产环境不得暴露 gdbserver 端口或授予容器 ptrace 能力。

## 检测与防御

- 检测（环境审计视角）：容器启动参数中出现 `--pid=host`、`--cap-add=SYS_PTRACE`、暴露 gdbserver 端口（1234/10000 等）；宿主机出现对容器进程的 ptrace attach。
- 防御：生产容器禁止 `--pid=host` 与 `SYS_PTRACE`；调试端口只绑 127.0.0.1；CTF 环境用完即删容器与镜像，避免带调试能力的镜像外流。
