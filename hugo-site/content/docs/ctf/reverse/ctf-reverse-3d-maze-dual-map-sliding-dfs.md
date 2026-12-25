---
id: ctf-reverse-3d-maze-dual-map-sliding-dfs
title: 变化三维迷宫逆向：8×8×8 索引(V=x+8y+64z)、方向键滑行至撞墙、双地图按步数奇偶交替的 DFS 求路径
type: scenario
domain: ctf
path: ctf/reverse
technique: 3d-maze-dual-map-sliding-move-dfs
tags:
- ctf
- reverse
- maze
- dfs
- 3d
- stateful
- anti-debug
- tls-callback
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1127
  verified_at: '2026-12-13T07:11:27+08:00'
  notes: 已对照原文全文及8张截图核对，三维索引/滑行语义/双地图奇偶交替与重建DFS一致，重放路径sdwusanwduawus及MD5一致，无比赛名无flag泄漏
url: /docs/ctf/reverse/ctf-reverse-3d-maze-dual-map-sliding-dfs/
draft: false
kb_aliases:
- 三维迷宫逆向
- 双地图交替迷宫
- 滑行式移动迷宫
- 8x8x8 立方体迷宫
- 状态相关迷宫
---

## 一句话结论

程序把迷宫做成 8×8×8 的立方体，位置用一维下标 `V = x + 8*y + 64*z`（x、y、z 越界检查分别表现为 `%8`、`%64` 与 `512` 上界）；每个方向键不是走一格，而是在 `while` 循环里沿方向持续滑行，直到下一格是墙（1）才停；更关键的是每走一步，隐藏线程会把迷宫基址指针在 map1/map2 之间切换（终点 436 只在 map2 中可达），因此必须按"步数奇偶 + 当前位置"建状态做 DFS/BFS，并按滑行语义计算每步落点。

## 原理

- **索引推导维度**：反编译里 `a/d` 用 `V%8` 检查、`s/w` 用 `V%64` 检查、`n/u` 用 `V-64<0` / `V+64>=512` 检查，分别对应 x 在 8 内、y 在 64 内（步长 8）、z 在 512 内（步长 64）；即 `V = x + 8*y + 64*z`，共 512 格。方向映射：a/d = ∓/±1，w/s = ∓/±8，n/u = ∓/±64。
- **滑行式移动**：每个方向的处理是一个 `while(1)`：先做边界检查（越界直接 wrong），再检查"下一格"是否为墙（`maze[V±step] != 0`），是墙则跳出循环停在原地；否则 `V ±= step` 继续前进。也就是说一次按键会移动到该方向第一个墙前的位置，按下标逐步建图会得到错误的转移关系。
- **地图按步数交替**：`main` 使用的迷宫指针 `off_7FF63A4B6200` 会被另一个函数改写——启动时经 TLS 回调解密出的隐藏函数在校验移动计数变化后，把 `qword_7FF63A4B6240[-8]`（即该指针槽）在 `&unk_7FF63A4B6000`（map1）与 `qword_7FF63A4B6240`（map2）之间轮换。原文按"第偶数步用 map1、第奇数步用 map2"的规律复现成功，且终点 436（`x=4,y=6,z=6`）位于 map2。
- **TLS 回调解密与反调试（分析障碍）**：`TlsCallback_0` 在 `a2==1` 时对 `sub_7FF63A4B1A60` 所在区段 `VirtualProtect(...,0x2000,0x40)` 后，用 114 字节的 `v5` 数组对函数体偏移 +182 处逐字节异或解密——静态看到的是密文，必须动态跑过回调或手工复算密钥才能还原隐藏函数。解密出的函数除地图轮换外还检查硬件断点：`GetThreadContext` 后若 `Dr0~Dr3` 任一非零，就通过 `GetProcAddress` 解析出的函数（名称字符串本身用 `(c-100)^0x55` 混淆）终止当前进程；另一个函数以同样方式解出名字并调 `NtSetInformationThread(当前线程, 17, 0, 0)`（ThreadHideFromDebugger）隐藏线程。
- **为什么"变化"是考点**：普通迷宫题地图固定、一步一移，BFS 一遍出解；本题移动语义（滑行）与地图随步数切换共同构成状态相关转移，必须把 `(步数奇偶, V)` 纳入状态，否则求出的路径在原程序里走不通。

## 触发条件

- 程序读取单字符方向输入（本例 a/d/w/s/n/u），每个分支是 `while` 循环 + 边界检查 + 墙壁检查。
- 数据区存在 512 字节（或成倍）的 0/1 迷宫数组，且终点是下标常量比较（`if (V == 436)`）。
- 存在按移动计数的地图切换（线程/定时器/TLS 回调改写全局指针），或同一路径在多次运行时结果不同。
- 静态函数区段不可解析（TLS 回调/VirtualProtect 解密），需动态辅助。

## 利用步骤

1. 从方向分支的边界条件反推维度：`%8` 为 x、`%64` 内的 8 步长为 y、`512` 上界与 64 步长为 z，得到 `V = x + 8y + 64z` 与方向偏移表。
2. 把每个方向的 `while` 循环翻译成"滑行"函数：从 V 出发，若下一格越界则非法；若下一格是墙则停；否则前进一步，直到停住——得到 `slide(V, dir, maze)`。
3. 提取两套地图：直接 dump `&unk_...6000` 与 `qword_...6240` 指向的 512 字节数组；若指针被隐藏函数改写，先动态跑过 TLS 回调，再在切换点下断记录两个缓冲区。
4. 确认状态切换规律：在隐藏函数写指针槽处下断，或用"已知输入 + 观察位置/地图"打表，确认按步数奇偶选择 map1/map2（原文 DFS 中 `cnt%2==0 → map1`）。
5. 以 `(cnt%2, V)` 为状态做 DFS/BFS：对每个方向求 `slide` 落点，若该落点合法（未越界）则转移到 `(cnt+1, V')`；到达 436 记录路径。注意朝墙按键是零位移但步数仍 +1（地图会切换），严格建模时也应允许 `V'==V` 的转移并用深度上限防止自环；原文样本的解法未用到零位移步。原文用带深度上限（15）的 DFS 得到路径。
6. 用原程序验证路径（本例成功路径 `sdwusanwduawus`，原文随后对输入取 MD5 作为答案格式）。

## PoC

滑行与双地图 DFS 骨架（示意，方向偏移按原文）：

```python
# V = x + 8*y + 64*z ; a/d: -1/+1, w/s: -8/+8, n/u: -64/+64
maps = [map1, map2]          # 两套 512 字节数组，0 通路 / 1 墙
offs = {'a': -1, 'd': 1, 'w': -8, 's': 8, 'n': -64, 'u': 64}
bound = {'a': lambda V: V % 8 - 1 >= 0,
         'd': lambda V: V % 8 + 1 < 8,
         'w': lambda V: V % 64 - 8 >= 0,
         's': lambda V: V % 64 + 8 < 64,
         'n': lambda V: V - 64 >= 0,
         'u': lambda V: V + 64 < 512}

def slide(V, d, maze):
    while True:
        if not bound[d](V):
            return None                      # 越界即失败
        if maze[V + offs[d]]:
            return V                         # 下一格是墙，停在原地
        V += offs[d]

def dfs(cnt, V, path):
    if cnt > 15:
        return
    if V == 436:                             # 终点，位于 map2
        print(path)
        return
    maze = maps[cnt % 2]                     # 步数奇偶切换地图
    for d in 'adnsuw':
        nxt = slide(V, d, maze)
        if nxt is not None and nxt != V:     # 严格建模时也可允许 nxt==V（零位移仍切换地图），需深度上限防自环
            dfs(cnt + 1, nxt, path + d)

dfs(0, 0, '')
# 原文样本输出：sdwusanwduawus
```

## 变体与关联

- 变体：地图切换可改为按输入字符类型、时间、随机数或前一步位置切换；统一处理方式是把"切换条件"纳入状态（本例是步数奇偶）。
- 变体：移动语义可改为"走到第一个可转向路口停下"或"遇到墙反弹"，按反编译的 `while` 终止条件如实建模即可。
- 关联 [[ctf-reverse-fixed-grid-wasd-maze-bfs-path-md5]]：标准二维一步一移迷宫 BFS；本卡的差异在三维索引、滑行移动与状态相关地图。
- 关联 [[ctf-reverse-tls-callback-exception-vm-sm3-maze]]：同样有 TLS 回调隐藏真实逻辑；本卡的 TLS 回调负责解密防调试函数并驱动地图切换，解题核心仍是状态搜索。
- 关联 [[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]：`NtSetInformationThread(ThreadHideFromDebugger)` 的识别与绕过；本卡只作为分析障碍提及。
- 边界：若解密后的隐藏逻辑依赖真实时间/随机源，滑动与切换顺序可能不可静态复现，需要动态记录；原文样本的行为是确定性的。

## 检测与防御

- 出题/保护视角：地图加密、滑行语义、状态相关地图与反调试能提高分析成本，但地图与转移规则最终都要进内存，动态 dump 后状态搜索仍可解。
- 分析视角：遇到"输入字符 → while 循环修改位置下标"的结构先反推维度与移动语义；静态函数区段不可读时优先查 TLS 目录并在回调后 dump；调试时避免使用硬件断点，防止被 Dr 检查终止。
- 现实软件若用"路径/序列"做授权，关键判定应放服务端，客户端迷宫/序列校验可被动态提取。
