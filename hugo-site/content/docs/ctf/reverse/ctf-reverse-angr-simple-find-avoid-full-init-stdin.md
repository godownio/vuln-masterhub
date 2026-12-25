---
id: ctf-reverse-angr-simple-find-avoid-full-init-stdin
title: angr 符号执行基础 find/avoid：IDA 反汇编定位成功路径 0x400A84 与失败路径 0x400A90，full_init_state + simgr.explore(find, avoid)，found[0].posix.dumps(0) 直接取出通过校验的 stdin 输入
type: scenario
domain: ctf
path: ctf/reverse
technique: angr-find-avoid-full-init-state-stdin-dumps
tags:
- ctf
- reverse
- angr
- symbolic-execution
- crackme
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1440
  verified_at: '2026-12-20T21:22:12+08:00'
  notes: 已对照原文核对：angr.Project、full_init_state、simgr.explore(find=0x400A84, avoid=0x400A90)、simgr.found[0].posix.dumps(0).strip 与原文脚本一致（项目文件名以占位 crackme 代替，Python3 写法调整已注明）；卡片无赛事名/题名/flag 值。
url: /docs/ctf/reverse/ctf-reverse-angr-simple-find-avoid-full-init-stdin/
draft: false
kb_aliases:
- angr 基础用法
- angr find avoid
- simgr.explore
- posix.dumps(0)
- 符号执行解 crackme
- full_init_state
---

## 一句话结论

对一个输入 flag 做校验的 crackme：IDA 反汇编拿到成功分支地址（find=0x400A84）与失败分支地址（avoid=0x400A90），用 angr 的 `full_init_state` + `simgr.explore(find, avoid)` 让符号执行自动跑到成功路径，再 `simgr.found[0].posix.dumps(0)` 取出该路径的 stdin 字节，即通过校验的 flag。

## 原理

- **符号执行**：angr 把程序的输入当符号变量，沿控制流探索所有可能路径；`explore(find=..., avoid=...)` 在「到达 find 且从未经过 avoid」时停止，返回满足条件的 state。
- **find/avoid 来源**：先对目标二进制做 IDA 反汇编，找到「正确」分支（打印成功）和「错误」分支（打印失败），把地址直接写进 explore。这是最简单、无需手工建模输入的 angr 用法——配合 `full_init_state()` 从程序入口带着完整初始化状态开跑。
- **取解**：`simgr.found[0].posix.dumps(0)` 把该 state 的 stdin（fd 0）内容 dump 出来，`strip('\0\n')` 去掉填充，即得 flag。

## 触发条件

- 二进制是「读入字符串 → 比较/校验 → 成功/失败分支」的 crackme（无强反调试/反模拟）；
- 能用 IDA 等定位成功与失败分支地址；
- 安装 angr（`angr.Project` 可加载）。

## 利用步骤

1. IDA 打开二进制，反汇编定位成功路径地址（find=0x400A84）与失败路径地址（avoid=0x400A90）。
2. 写 angr 脚本：`p = angr.Project("目标文件")`；`simgr = p.factory.simulation_manager(p.factory.full_init_state())`；`simgr.explore(find=0x400A84, avoid=0x400A90)`。
3. 取 `simgr.found[0].posix.dumps(0).strip('\0\n')` 输出，即 flag。
4. 本地验证：把输出的输入喂给程序，确认打印成功。

## PoC

```python
import angr

def main():
    p = angr.Project("crackme")
    simgr = p.factory.simulation_manager(p.factory.full_init_state())
    simgr.explore(find=0x400A84, avoid=0x400A90)
    return simgr.found[0].posix.dumps(0).strip(b'\0\n')

if __name__ == '__main__':
    print(main())
```

（原文为 Python 2 写法 `print main()` 与 `.strip('\0\n')`；这里按 Python 3 / 新版 angr 调整。）

## 变体与关联

- 变体：读文件/argv 的题改用 `SimFile` 或 `entry_state(args=...)`；带反调试的题从跳过反调试的地址 blank_state 起跑。
- 关联：[[ctf-reverse-angr-symbolic-argv-buf-symbolic-bytes-printable]]、[[ctf-reverse-angr-simfile-symbolic-file-input]]、[[ctf-reverse-angr-constraints-avoid-path-explosion]]、[[ctf-reverse-angr-obfuscated-opcode-scan-auto-avoid-list]]（更复杂输入建模/防路径爆炸/自动找 avoid）。
- 变体：explore 卡住时改用 `find=命中打印好的函数地址`、或加 `avoid` 多个失败分支。

## 检测与防御

- 本卡为 CTF 逆向 angr 基础用法。
- 出题侧对抗 angr：反模拟/反符号执行（符号变量参与不支持的指令、时间/环境检测）、路径爆炸；检测侧可用 `SymbolicPath` 类环境特征。
- 做题侧：先用 IDA/strings 定位成功失败分支再 explore，比盲跑快得多。
