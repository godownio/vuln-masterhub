---
id: defense-detection-linux-binfmt-misc-shadow-suid-rule-check-remove
title: 影子 SUID 排查与清除：检查 /proc/sys/fs/binfmt_misc 下点号隐藏规则文件的 interpreter/flags(C)/magic，用 echo -1 注销规则或删除 binfmt_misc.ko
type: scenario
domain: defense
path: defense/detection
technique: binfmt-misc-shadow-suid-rule-check-remove
tags:
- defense
- detection
- linux
- binfmt-misc
- suid
- persistence
- incident-response
- credentials
- rootkit
- forensics
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1331
  verified_at: '2026-12-16T20:19:13+08:00'
  notes: 已对照原文全文与 18 张图核对：检查 mount | grep binfmt_misc、ls -la /proc/sys/fs/binfmt_misc 基线仅 register/status、额外点号规则（.ntfs-3g）逐条 cat 看 interpreter/flags(C)/offset/magic、echo -1 写入规则文件注销、modinfo -n binfmt_misc 后 rm .ko 的应急清除、以及缺解释器时 ping 报 No such file or directory 但 ls -l 显示 -rwsr-xr-x 的误诊线索均与原文/截图一致；合法规则可能是系统自带（原文提醒勿误删）；dedup 判 new（top related 为同篇攻击卡与其他 SUID 提权卡，检测视角不同）；原文未声明受影响版本，未设 affected_versions；未复跑。
url: /docs/defense/detection/defense-detection-linux-binfmt-misc-shadow-suid-rule-check-remove/
draft: false
kb_aliases:
- 影子SUID检测
- binfmt_misc 规则排查
- binfmt_misc 隐藏文件
- 检查 flags C
- 清除 binfmt_misc 规则
- shadow suid detection
- binfmt_misc 后门排查
- SUID 完整性校验绕过检测
---

## 一句话结论

攻击者可用 binfmt_misc 注册“影子 SUID”规则（magic 匹配已有 setuid 二进制、interpreter 指向攻击者普通文件、flags 带 `C`）绕过对 SUID 文件自身的完整性检查；排查时在确认内核带 `BINFMT_MISC` 且已 `mount | grep binfmt_misc` 后，必须 `ls -la /proc/sys/fs/binfmt_misc`（`-a` 才能看到点号开头的隐藏规则文件）并 `cat` 每个规则文件核对 `interpreter` 是否非系统路径、`flags` 是否含 `C`（或 `OC`）、`magic` 是否对齐某个 SUID 二进制头；确认后 `echo -1 > /proc/sys/fs/binfmt_misc/<rule>` 注销，必要时删除 `binfmt_misc.ko` 模块文件。

## 原理

- **影子 SUID 留下的唯一线索在 `/proc/sys/fs/binfmt_misc`**：binfmt_misc 规则以文件形式暴露在 `/proc/sys/fs/binfmt_misc/<name>`，写入 `register`（需 root）即生效。它不创建新 SUID 文件、不改原 SUID 二进制，所以 `find / -perm -4000`、文件哈希、`dpkg --verify`、`rpm -Va` 都发现不了；只能看规则目录和内核模块。
- **合法基线**：`/proc/sys/fs/binfmt_misc` 默认只应有 `register`、`status` 两个文件（`ls -la` 时还会有 `.`、`..`，目录权限 `drwxr-xr-x`、`register` 为 `--w-------`、`status` 为 `----------`）。多出任何文件即需检查。
- **隐藏规则**：规则名以 `.` 开头（原文示例 `.ping`，另有伪装成系统规则的 `.ntfs-3g`）时，不带 `-a` 的 `ls` 看不到——所以排查必须 `ls -la` / `ls -a`。
- **规则内容判读**：`cat /proc/sys/fs/binfmt_misc/<rule>` 会输出 `enabled`（或 disabled）、`interpreter <路径>`、`flags: <标志>`（`C`=credentials：按被解释的二进制而不是解释器计算凭证；`O`=open-binary；常见恶意组合 `OC`）、`offset`、`magic <hex>`。恶意特征：`interpreter` 指向 `/home`、`/tmp`、`/dev/shm` 等非系统路径，或 `flags` 带 `C`；`magic` 常以 `7f454c46020101…`（ELF 头）开头并可与某个 root SUID 二进制的前 128 字节对应（如 `/bin/ping`）。
- **不要一棍子打死**：原文提醒也可能是合法规则（如发行版/qemu/wine/ntfs-3g 自带规则），需对照其它文件/包管理器是否自带该规则确认合法性。
- **副作用线索（易误诊）**：删除/缺失解释器后，执行被匹配的 SUID 程序会报 `-bash: /bin/ping: No such file or directory`，而 `ls -l `which ping`` 明明显示 `-rwsr-xr-x 1 root root ... /bin/ping` 存在——错误被系统归咎于 SUID 文件本身，实为 binfmt 规则指向不存在的解释器。
- **清除途径**：写 `-1` 到规则文件注销该规则（`echo -1 > /proc/sys/fs/binfmt_misc/<rule>`）；没有额外保护时，原文给出更粗暴的删除 `binfmt_misc` 内核模块文件（`modinfo -n binfmt_misc` 找到 `.ko` 后 `rm`）——会影响依赖 binfmt 的其它格式，需谨慎。

## 触发条件

- 怀疑 Linux 主机被植入“影子 SUID”持久化：已拿到低权限 shell/webshell 后攻击者还要回 root、出现无新 SUID 文件的提权、或有人使用 SUID bash 之外的隐蔽方式。
- 可读取 `/proc/sys/fs/binfmt_misc`（root 或能列 `/proc`）；能写 `register`/规则文件（root）才能清除。
- 内核配置启用 `binfmt_misc` 且文件系统已挂载（`grep 'BINFMT_MISC' /boot/config-$(uname -r)` 有 `=y`/`=m`，`mount | grep binfmt_misc` 有输出）。
- 执行某 SUID 程序报 “No such file or directory” 但文件实际存在（强线索）。

## 利用步骤

1. 确认内核与挂载：`grep 'BINFMT_MISC' /boot/config-$(uname -r)`；`mount | grep binfmt_misc`（没有挂载则通常无内存中的规则；装了 systemd-binfmt 的服务会按 `/etc/binfmt.d` 注册，也需看）。
2. 看规则目录（必须带 `-a`）：
   ```
   ls -la /proc/sys/fs/binfmt_misc
   ```
   基线只有 `register`、`status`；出现额外文件（尤其 `.` 开头，如 `.ping`、`.ntfs-3g`）即告警。
3. 逐个读取规则内容，核对四要素：
   ```
   cat /proc/sys/fs/binfmt_misc/<rule>
   # enabled
   # interpreter /home/user/interpreter        <- 非系统路径？普通用户文件？
   # flags: OC                                 <- 含 C（credentials）？
   # offset 0
   # magic 7f454c46020101...                   <- ELF 头，对应哪个 SUID 二进制？
   ```
   与 `find / -xdev -perm -4000 -type f -ls` 对照 magic 是否就是其中某个 SUID 文件头；与包管理器（`dpkg -S`/`rpm -qf`）确认该规则是否发行版自带。
4. 判定：`flags` 含 `C`/`OC` + `interpreter` 非系统路径 + magic 指向现有 SUID 二进制 → 影子 SUID（见关联攻击卡）。
5. 注销规则：`echo -1 > /proc/sys/fs/binfmt_misc/<rule>`，再 `ls -la` 确认文件消失；复测执行被劫持的 SUID 程序是否恢复正常。
6. 应急清除模块（原文方案，慎用）：`modinfo -n binfmt_misc` 得到 `.ko` 路径（如 `/lib/modules/4.10.0-42-generic/kernel/fs/binfmt_misc.ko`）→ `rm $(modinfo -n binfmt_misc)`（会影响所有 binfmt 功能；应先确认无合法规则在使用）。
7. 若解释器被删只会看到误导性报错：`ping` → `-bash: /bin/ping: No such file or directory`，但 `ls -l $(which ping)` 显示 `-rwsr-xr-x root root`，回到第 2 步查规则。

## PoC

```bash
# 1) 是否启用 binfmt_misc
grep 'BINFMT_MISC' /boot/config-$(uname -r)
mount | grep binfmt_misc

# 2) 列出规则（-a 才能看到点号隐藏文件）
ls -la /proc/sys/fs/binfmt_misc

# 3) 读取每条规则，核对 interpreter / flags / offset / magic
for f in /proc/sys/fs/binfmt_misc/*; do
  case "$f" in */register|*/status) continue;; esac
  echo "== $f"; cat "$f"
done

# 4) 注销可疑规则
echo -1 > /proc/sys/fs/binfmt_misc/.ping
ls -la /proc/sys/fs/binfmt_misc

# 5) 应急：删除 binfmt_misc 内核模块文件（原文方案，慎用）
modinfo -n binfmt_misc
rm $(modinfo -n binfmt_misc)
```

注：命令按原文整理（第 5 步为本机不存在的破坏性操作，勿照搬执行）；未实际复现。

## 变体与关联

- 攻击手法卡：[[pentest-persistence-linux-binfmt-misc-shadow-suid-c-credentials-interpreter]]（注册 `.ping` + `C` 标志 + 解释器拿 root）。
- 其它“运行态检测/清除”卡：[[defense-detection-arthas-agent-memshell-detect-remove]]；其它 Linux 持久化对照：[[pentest-persistence-linux-suid-bash-hidden-backdoor]]、[[pentest-persistence-linux-lkm-text-hook-ftrace]]。
- 变体：规则名伪装为系统规则（`.ntfs-3g`）；扩展名规则 `E`（如 `.py`）配合 setuid 文件；`flags` 为 `OC`/`C` 均可；规则在 `/etc/binfmt.d/*.conf`（systemd-binfmt）持久化时还要查配置文件。
- 边界：`binfmt_misc` 未启用时无此面；已 `echo 0 > .../status` 禁用后规则不生效但文件仍在；容器内看到的 `/proc/sys/fs/binfmt_misc` 可能受宿主/命名空间影响；合法规则（qemu-user、wine、mono）不要误删。

## 检测与防御

- 检测：基线化 `/proc/sys/fs/binfmt_misc` 目录文件清单并告警新增文件（含隐藏文件）；auditd 监控对 `/proc/sys/fs/binfmt_misc/register` 及规则文件的写入；`interpreter` 指向 `/home`、`/tmp`、`/dev/shm` 等路径、`flags` 含 `C`、magic 对齐 `find / -perm -4000` 结果之一即告警；异常告警“SUID 程序 No such file or directory 但文件存在”。
- 防御：无需 binfmt 时 `echo 0 > /proc/sys/fs/binfmt_misc/status` 禁用或用 `install binfmt_misc /bin/false` 等模块黑名单；限制 root 获取与 root 会话时长；`nosuid` 挂载不相关分区；SELinux/AppArmor 策略；`rpm -Va`/`dpkg --verify` 之外补做运行态/内核态检查；保留 `/boot/config` 基线与主机完整性监控；对 binfmt 规则变更建立审计与回滚流程。
