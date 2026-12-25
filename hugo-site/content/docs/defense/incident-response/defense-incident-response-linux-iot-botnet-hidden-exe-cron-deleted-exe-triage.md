---
id: defense-incident-response-linux-iot-botnet-hidden-exe-cron-deleted-exe-triage
title: Linux IoT 僵尸网络主机排查与狩猎：find 查隐藏可执行文件、cron/持久化五件套、ld.so.preload、/proc/*/exe (deleted) 扫描，YARA 以 buildinfo 模块名 catstorm/Bot 为锚点，命令审计检索 IOT_DONE 回显
type: scenario
domain: defense
path: defense/incident-response
technique: linux-iot-botnet-hidden-exe-cron-deleted-exe-triage
tags:
- incident-response
- detection
- yara
- linux
- iot
- botnet
- procfs
- deleted-exe
- persistence
- hunting
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1550
  verified_at: '2026-12-25T21:03:14+08:00'
  notes: 已对照原文核对：find/隐藏文件、cron、持久化五件套、ld.so.preload、(deleted) exe 扫描、YARA 锚点 catstorm/Bot 与 2 of、IOT_DONE 狩猎均一致；YARA meta 中的样本 hash 已改为占位符（IOC 清理）。
url: /docs/defense/incident-response/defense-incident-response-linux-iot-botnet-hidden-exe-cron-deleted-exe-triage/
draft: false
kb_aliases:
- Linux 僵尸网络排查
- IoT 挖矿/僵尸主机自查
- 隐藏可执行文件排查
- (deleted) exe 排查
- ELF_CatStorm_Bot YARA
- catstorm/Bot YARA
- IOT_DONE 检索
- 持久化五件套排查
- /etc/ld.so.preload 排查
---

## 一句话结论

对 CatStorm 类 Go IoT 僵尸网络的主机排查：用 `find`（不要 `ls -la | grep`，busybox/coreutils 列格式不一致会漏行）查 `/dev/shm`、`/tmp`、`/var/tmp` 下的隐藏/可执行文件；查 `crontab -l` 与 `/etc/cron.d/*`；核对持久化五件套 `/etc/systemd/system/bot-update.service`、`/usr/lib/systemd/systemd-update`、`/etc/rc.local`、`/etc/profile.d/system-update.sh`、`/etc/init.d/system-update`；读 `/etc/ld.so.preload`；遍历 `/proc/*/exe` 输出所有 `(deleted)` 进程（自删除样本的关键痕迹）；YARA 以 `catstorm/Bot` 模块路径为必需锚点 + `2 of (MoneroMiner/Tcpstompflood/Httpbypassflood/bot-update.service//etc/profile.d/system-update.sh)` 并限定 `uint32(0)==0x464c457f` 与 `filesize<20MB`；流量/命令审计里检索投放脚本固定回显 `IOT_DONE`。

## 原理

- **排查项对应行为**：隐藏文件名池 `/tmp/.<品牌词>`、`.b`（`-name '.*'` / `-perm -111`）；cron `/etc/cron.d/system-update`（`@reboot`+`*/10`）与投放脚本写入的 `*/5 * * * * /dev/shm/.b full`；三个已实证持久化路径 + `installCron`/`installInitd`/`installRcLocal` 对应的潜在 `/etc/rc.local`、`/etc/init.d/system-update`；`/etc/ld.so.preload` 在样本字符串中存在但本次运行期未写（保留为静态结论）；`(deleted)` exe 对应“copy→exec→unlink”自删除；CPU 异常用于找挖矿/洪泛期进程；同名进程数十个突增对应环境不符时的降级 fork 形态。
- **为什么用 `find` 不用 `ls -la | grep`**：`ls` 的列格式在 busybox 与 coreutils 间不一致，多列排列时还会漏行，换 `find` 才稳。
- **为什么要查 `(deleted)` exe**：自删除后磁盘上查不到文件不代表没有进程在跑；磁盘取证找不到文件，但 `/proc/<pid>/exe` 会指向 `... (deleted)`（`ls -l /proc/<pid>/exe` 普通用户读不到，需 root）。
- **YARA 取舍**：`$a1 = "catstorm/Bot"` 做必需锚点——Go 模块路径同时出现在 `pclntab` 与 buildinfo，剥符号表也去不掉，属家族级专属串；去掉 `System Update Service` 这类通用短语（任何 systemd 文档都匹配、误报率极高），换成完整路径 `/etc/profile.d/system-update.sh` 几乎不可能误报；`filesize < 20MB` 防大文件内偶然字节序列命中，同时保留 ELF 魔数 `uint32(0)==0x464c457f` 校验。变种改了模块名时可放宽为 `$a1 or $p2 or 2 of ($b1..$b3)`，误报率上升，只建议定向狩猎用。
- **`IOT_DONE` 狩猎**：投放脚本完成后的固定回显（`echo IOT_DONE`），是攻击者自己留下的标记；全网流量或主机命令审计里检索该字符串，命中即高度可疑。
- **降级形态的漏检提醒**：环境判定失败时样本不写任何持久化文件、也不自删除（只 fork 一堆同名进程），只按 `systemd-update`/`.t_`/`(deleted)` 查会漏，需配合进程异常与 CPU/同名进程突增判断。

## 触发条件

- 主机疑似被 IoT 僵尸网络（CatStorm 类 Go 样本）占用，或需要对该家族做狩猎/应急。
- 具备主机 shell/镜像访问权限（root，才能读 `/proc/<pid>/exe` 与 `/etc` 文件）或流量/命令审计日志。
- 有 YARA 引擎可用于样本扫描；`/proc` 可读。

## 利用步骤

1. 按第 2 节六组命令做主机自查（隐藏文件、cron、持久化五件套、ld.so.preload、`(deleted)` exe、CPU 异常）。
2. 对可疑文件（`/dev/shm/.b`、`/usr/lib/systemd/systemd-update`、`/tmp/.<brand>`）与内存镜像跑 YARA 规则 `ELF_CatStorm_Bot`。
3. 在命令审计/蜜罐日志/PCAP 字符串中检索 `IOT_DONE`、`INFECTED`、`NOBOT`、`NODROP`，命中即回溯来源 IP 与时间线。
4. 若发现 `(deleted)` 进程：先在 kill 前 `cp /proc/<pid>/exe /tmp/sample.bin` 取样，再清理持久化五件套与 `/tmp/.bot.full.lock`。
5. 反调试型样本的 exec 频率检测（bpftrace/auditd）见关联卡；用 eBPF 而非 strace 观测，避免样本转入自 exec 空转。

## PoC

```bash
# 1. 隐藏文件形式的落地（不依赖 ls 输出格式，兼容 busybox / coreutils）
find /dev/shm /tmp /var/tmp -maxdepth 1 -type f -name '.*' 2>/dev/null
find /dev/shm /tmp /var/tmp -maxdepth 1 -type f -perm -111 2>/dev/null

# 2. cron 中的可疑任务
crontab -l 2>/dev/null | grep -E '\.b|\.d|/dev/shm'
cat /etc/cron.d/* 2>/dev/null | grep -v '^#'

# 3. 持久化五件套（/lib 与 /usr/lib 在 usrmerge 上为同一路径，不重复计）
ls -la /etc/systemd/system/bot-update.service \
       /usr/lib/systemd/systemd-update \
       /etc/rc.local \
       /etc/profile.d/system-update.sh \
       /etc/init.d/system-update 2>/dev/null

# 4. 全局预加载（高危信号，非空即需排查）
cat /etc/ld.so.preload 2>/dev/null

# 5. 自删除的可执行文件（关键，普通 ls 看不到）
for p in /proc/[0-9]*; do
  l=$(readlink $p/exe 2>/dev/null)
  case "$l" in *"(deleted)"*) echo "${p##*/}  $l" ;; esac
done

# 6. 资源异常
ps aux --sort=-%cpu | head -10
```

```yara
rule ELF_CatStorm_Bot
{
    meta:
        description = "CatStorm Go botnet client"
        date        = "2026-12"
        hash        = "<sample_sha256>"

    strings:
        $a1 = "catstorm/Bot" ascii
        $b1 = "MoneroMiner" ascii
        $b2 = "Tcpstompflood" ascii
        $b3 = "Httpbypassflood" ascii
        $p1 = "bot-update.service" ascii
        $p2 = "/etc/profile.d/system-update.sh" ascii

    condition:
        uint32(0) == 0x464c457f and
        filesize < 20MB and
        $a1 and 2 of ($b*, $p*)
}
```

```bash
# 狩猎：命令审计/日志里检索投放框架回显标记
grep -R "IOT_DONE" /var/log/ /path/to/honeypot/logs/ 2>/dev/null
```

## 变体与关联

- **反调试检测**：execve 频率（bpftrace `sys_enter_execve`/auditd，10 秒 >50 次）见 [[code-analysis-reverse-anti-debug-tracerpid-self-exec-loop-ebpf-observation]]。
- **样本侧手法**：六路持久化 [[pentest-persistence-linux-systemd-cron-profile-six-path-botnet]]；自删除与 comm=basename [[pentest-persistence-linux-self-delete-copy-exec-unlink-basename-comm]]；投递链 [[pentest-initial-access-iot-telnet-default-credential-botnet-dropper]]。
- **同类应急卡**：[[defense-incident-response-linux-miner-competitor-kill-a7-script-ld-preload-known-hosts]]（挖矿木马清竞争对手 + ld.so.preload）、[[defense-incident-response-proc-pid-fd-deleted-file-recovery]]（被删文件读回）、[[defense-forensics-linux-process-name-masquerade-comm-cmdline]]（进程名三源核对）、[[defense-detection-linux-memfd-fileless-process]]（memfd 检测，区分 (deleted) exe 与 /memfd:）。
- **边界**：降级 fork 模式下无隐藏文件/持久化/自删除特征，需结合进程与资源异常；变种改模块名时 YARA 需放宽；`(deleted)` 扫描与 `/etc` 读取需要 root；`ls -la | grep` 方式在 busybox 上会漏行。

## 检测与防御

- **检测（部署）**：YARA `ELF_CatStorm_Bot` 纳入巡检；文件完整性监控覆盖 `/etc/systemd/system`、`/etc/cron.d`、`/etc/profile.d`、`/etc/init.d`、`/etc/rc.local`、`/etc/ld.so.preload`、`/usr/lib/systemd`、`/dev/shm`；auditd watch 上述路径写事件与 execve 异常频率；命令审计检索 `IOT_DONE`/`INFECTED`/`NOBOT`/`NODROP`；周期快照 `/proc/*/exe` 里的 `(deleted)`。
- **防御与处置**：改默认口令、关公网 Telnet、`/tmp` `/dev/shm` `/var/tmp` 挂 `noexec`、出站白名单；确认感染后先取样（`cp /proc/<pid>/exe`）、清持久化五件套 + `/tmp/.bot.full.lock`、杀进程、复查 `/proc/*/exe` 与 cron/systemd 残留；对同网段设备做漏洞/口令普查。
