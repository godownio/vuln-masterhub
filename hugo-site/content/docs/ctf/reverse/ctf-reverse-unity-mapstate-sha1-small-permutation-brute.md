---
id: ctf-reverse-unity-mapstate-sha1-small-permutation-brute
title: Unity 游戏胜利条件对地图状态串做 SHA1：4/5 个位置的小组合排列爆破还原旗标
type: scenario
domain: ctf
path: ctf/reverse
technique: unity-mapstate-sha1-small-permutation-brute
tags:
- ctf
- reverse
- unity
- dnspy
- sha1
- md5
- brute-force
- permutation
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1255
  verified_at: '2026-12-14T15:14:21+08:00'
  notes: 已对照原文 WinGame 代码与图24-28核对：前缀 clearlove9 + 21x17 MapState 十进制拼接、SHA1 目标 3F649F708AAFA7A0A94138DC3022F6EA611E8D01、nDestroyNum 为 4/5、permutations 枚举 4 位置得 (47,104,180,238)、命中后按 MD5 前 10 位大写生成旗标，均与原文一致。原文未标注组件版本，未设置 affected_versions。
url: /docs/ctf/reverse/ctf-reverse-unity-mapstate-sha1-small-permutation-brute/
draft: false
kb_aliases:
- Unity 地图状态 SHA1
- MapState 哈希爆破
- 小组合排列爆破
- WinGame SHA1
- 游戏胜利条件哈希
---

## 一句话结论

Unity 游戏的胜利条件把固定前缀与 17×21 的地图状态数组拼成字符串后做 SHA1，只有 4～5 个格子需要从墙/老家改成特定值；用 dnSpy 还原 `WinGame` 的拼接顺序与哈希常量后，枚举 66 个格子中选 4～5 个的排列（约 66⁴～66⁵），逐个算 SHA1 命中目标哈希，再按代码里的 MD5 前 10 位规则生成旗标。

## 原理

- **哈希校验可离线枚举**：`WinGame` 在 `nDestroyNum == 4 || nDestroyNum == 5` 时，把固定前缀 `clearlove9` 与 `MapState[i,j]` 的 17×21 个值依次拼接，计算 SHA1 与硬编码值比较；命中即显示旗标。
- **状态空间很小**：地图状态只有少量取值（墙=8、老家=9、其它），且只允许 4 或 5 个位置发生变化；需要枚举的是“哪几个位置变成了什么值”，不是 66 个格子的全值空间。
- **拼接顺序必须一致**：`for i in 0..0x14: for j in 0..0x10: str += MapState[i,j]`，必须按同样的行列顺序和值格式（`ToString()` 的十进制）重建字符串，否则哈希永远不匹配。
- **旗标派生**：命中后旗标为 `前缀 + MD5(str) 前 10 个十六进制字符`，按代码实现（UTF-8 字节、`X2` 大写、截取前 10）计算。
- **为什么可行**：SHA1 只作为校验 oracle，不用于加密；搜索空间 66P4≈1.7e7、66P5≈1.2e9，配合已知位置约束/剪枝可在可接受时间内完成。

## 触发条件

- 目标为 Unity 游戏，`Assembly-CSharp.dll` 等托管程序集未加密，可用 dnSpy/ILSpy 反编译。
- 胜利条件包含地图/棋盘状态拼接 + SHA1/MD5 等哈希比较，且哈希目标硬编码。
- 允许变化的格子数量很小（4～5），或存在其它可推导的约束（行列和、固定前缀）。
- 能复现拼接顺序与数值格式（十进制/字符编码）。

## 利用步骤

1. dnSpy 打开 `Managed/Assembly-CSharp.dll`，定位 `WinGame`/`OnTriggerEnter2D` 等胜利逻辑，记录固定前缀、`MapState` 维度、拼接顺序、哈希常量与旗标格式。
2. 还原地图初始状态（场景/关卡数据或代码常量），确认墙/老家/空地的取值与“可变化位置”集合。
3. 按代码顺序重建字符串：固定前缀 + 逐行逐列的状态值（十进制字符串）；先对一个已知状态算 SHA1 验证拼接正确。
4. 枚举 4 或 5 个位置的变化组合（可用 `itertools.permutations`/`combinations` + 值替换），对每个候选算 SHA1 与目标比较；用行列和/固定位置等约束剪枝。
5. 命中后按代码的 MD5 规则计算旗标（UTF-8、大写十六进制、截取前 10 位），或直接读取游戏内显示的旗标。
6. 若枚举量过大，先缩小可变化位置集合（如只考虑墙/老家格子）或用多进程/GPU 加速。

## PoC

```python
import hashlib, itertools

target = "3F649F708AAFA7A0A94138DC3022F6EA611E8D01"
prefix = "clearlove9"

def build(state):
    s = prefix
    for i in range(0x15):
        for j in range(0x11):
            s += str(state[i][j])
    return s

# 初始地图与可变化位置按题目还原；只枚举 4 个位置的替换
for perm in itertools.permutations(candidates, 4):
    state = apply(initial_state, perm)
    if hashlib.sha1(build(state).encode()).hexdigest().upper() == target:
        flag = "flag{" + hashlib.md5(build(state).encode()).hexdigest()[:10] + "}"
        print(flag)
        break
```

## 变体与关联

- 变体：哈希换成 MD5/SHA256/CRC32；拼接顺序可能是列优先、带分隔符或十六进制格式，必须按反编译代码复现。
- 变体：可变化位置更多时，用行列和、对称性、固定格子等约束剪枝，或改用 meet-in-the-middle。
- 关联：[[ctf-reverse-adfgvx-click-matrix-md5-constraint-brute-force]]（矩阵状态 + MD5 约束爆破）、[[ctf-reverse-fixed-grid-wasd-maze-bfs-path-md5]]（网格路径 + MD5）、[[ctf-reverse-ui-automation-pyautogui-pywinauto-game-solve]]（游戏自动化求解）。
- 边界：托管程序集被混淆/加密、拼接顺序无法还原、可变化位置数量大且无约束时，枚举不可行。

## 检测与防御

- 该卡为 CTF 逆向手法；现实中客户端哈希校验只作为谜题，不能作为安全边界。
- 防御视角：不要把旗标/授权条件只放在客户端哈希校验；服务端校验并加盐/HMAC，避免离线枚举。
- 检测信号：Unity 托管程序集中出现地图数组 + SHA1/MD5 常量 + 旗标拼接；进程内大量哈希计算。
