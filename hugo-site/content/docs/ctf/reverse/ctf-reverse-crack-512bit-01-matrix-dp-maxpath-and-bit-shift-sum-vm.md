---
id: ctf-reverse-crack-512bit-01-matrix-dp-maxpath-and-bit-shift-sum-vm
title: crack：512 位 0/1 输入按位累减 v27，令 v27==0 即求 512×512 矩阵最大路径和 → 简单 DP + 回溯输出位串；随后解密出的 VM 校验 v6+=digit<<i 满足 v6*7==0xf423f（解 79889000968999）
type: scenario
domain: ctf
path: ctf/reverse
technique: 512bit-matrix-dp-maxpath-and-bitshift-digit-sum-vm
tags:
- ctf
- reverse
- dp
- matrix
- vm
- bit-input
- max-path
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1321
  verified_at: '2026-12-16T13:42:55+08:00'
  notes: 已对照原文与截图核对：512×512 矩阵 DP 最大路径（v27 归零）与回溯、VM 校验 v6+=digit<<i 满足 v6*7==0xf423f（解 79889000968999）与原文一致；修正一处表述；未复测。
url: /docs/ctf/reverse/ctf-reverse-crack-512bit-01-matrix-dp-maxpath-and-bit-shift-sum-vm/
draft: false
kb_aliases:
- crack 题解
- 512 位 0/1 DP 最大路径
- v27 减到 0 = 最大值
- digit<<i 累加 vm 校验
---

## 一句话结论

一道逆向题（crack）：输入前 512 位只能是 0 或 1，程序按输入的位去解密一个数组/函数并把对应值从 `v27` 里减（`LODWORD(v27) = v27 - v13; HIDWORD(v27) -= v14`），最后要求 `v27 == 0`。看似只能爆破，但猜想让程序可解的话 `v27` 只能是**特殊值（最大值）**：把 512×512 的 `a[i][j]` 看成矩阵，每位 0/1 决定从 (i-1,j) 还是 (i-1,j-1) 走下来，问题变成求最大路径和 → `f[i][j] = max(f[i-1][j], f[i-1][j-1]) + a[i][j]`，回溯得唯一 512 位 0/1 串。拿答案后再动态跟踪解密出的函数发现是个 VM：它把输入各位数字累成 `v6 += (ord(c)-0x30)<<i`，校验 `v6*7 == 0xf423f` → 解一个十进制数 `79889000968999`；该 VM 后半与输入无关，把两段答案带入即过。

## 原理

- **输入格式**：程序限制输入的前 512 位只能是字符 `0` 或 `1`（非法字符弹 “Input no accept!”）。
- **check 的数值形式**（IDA 伪码）：逐位 index 取 `v12=`0`/`1`；若为 `'1'` 记 `num_of_one`；`v13 = *(_DWORD *)(func + 4*(v7 + index*v10))`（按已走过的 1 的个数和 index 查表），`v27 -= v13`（64 位拆 LOWORD/HIDWORD 处理借位：`v14 = v27 < v13; LODWORD(v27)=v27-v13; HIDWORD(v27)-=v14`）；最终 `if v27==0` 给 “You get it!”。
- **为什么是 DP**：`v27` 初值应是 0x100758E540F 量级（原文 exp 里 `if (f[i][j] >= 0x100758E540F)` 打印），也就是全部可拿的最大值——要使减完为 0，输入必须对应“每一步取最大”的路径。把每步的取值看成从上一步同一列或前一列转移过来的矩阵 `a[i][j]`：
  - `f[i][j] = max(f[i-1][j] + a[i][j], f[i-1][j-1] + a[i][j])`；
  - 转移来源 `1`（走 j-1）或 `0`（走 j）就是输入位；回溯输出 512 位答案（原文用 C++ 从 `func.mem` 读 512×512 矩阵，找到 f 等于最大值的终点后回溯；确认值确实是最大值且解唯一）。
- **VM 部分**：拿到 512 位答案后动态跟进“解密后的函数” `sub_431A020`，是自实现 VM。打日志看到 `reg[0]=input[0]`、`input[i]-=0x30`、`06 reg[0]=reg[6] (0x11)`、`Mul`、比较 `0xf423f` 等：逻辑等价于把十进制输入各位按位置加权累加 `v6 += (ord(input[i])-0x30) << i`（先 `input[i]-=0x30`，最终 `reg*7` 与 `0xf423f` 比较），最后 `v6 * 7 == 0xf423f` → 取一个满足的解（长度不限，原文选 `79889000968999`）。
- **收尾**：VM 后半段操作与 input 无关（解密另一段数据），把两段答案一起带入即可过 check（原文 “You get it!” 弹窗，窗口显示 `key:…`）。

## 触发条件

- 逆向题给出要求 0/1 输入、按输入逐步扣减一个累加值并要求归零的 check。
- 解密后的函数体可动态调试/打日志（或可脱壳得到 VM 解释器）。

## 利用步骤

1. 观察 check：把“按位扣 v27 直到 0”改写成“每步取值累加求最大值”→ 识别为矩阵路径 DP；先 dump 出 512×512 数组（原文 `func.mem`）。
2. DP：`f[i][j] = max(f[i-1][j], f[i-1][j-1]) + a[i][j]`（注意首列/首行初始化与 `c[i][j].num` 判多解），回溯路径得到 512 位 0/1 串。
3. 把 0/1 串作为第一段输入；动态跟踪解密后的 VM（设断点打寄存器/opcode 日志），发现 `v6 += digit<<i` 与 `v6*7==0xf423f`。
4. 解 `v6 = 0xf423f / 7 = 0x22e04d` 的十进制加权表示，取 `79889000968999`（或任一解）。
5. 两段一起输入，验证弹 “You get it!”。

## PoC

```cpp
// 矩阵 DP + 回溯（原文精简）
unsigned long long f[1111][1111], a[1111][1111];
int main(){
  freopen("func.mem", "r", stdin);
  for (int i=1;i<=0x200;i++) for (int j=1;j<=0x200;j++) scanf("%lld",&a[i][j]);
  for (int j=1;j<=0x200;j++){
    for (int i=1;i<=0x200;i++){
      f[i][j] = max(f[i-1][j]+a[i][j], f[i-1][j-1]+a[i][j]);
      // 记录来源 0/1，若两路相等标多解
    }
  }
  // 找到 f==最大值 的终点 (i,j)，get(i,j) 回溯输出 512 位路径
}
```

```text
VM 日志（节选）:
00 Mov reg[0] , 0x26a
03 Mov reg[1] , reg[0]
02 reg[0]=input[0]
1a 01 Mov reg[1] , 0x30  input[i]-=0x30
0c Sub reg[0] , reg[1]
...
01 Mov reg[1] , 0xf423f
16 reg[0] == reg[1] reg[0]=0  //check
=> v6 += (ord(input[i])-0x30) << i ;  v6*7 == 0xf423f  -> 79889000968999
```

说明：PoC 按原文代码整理（DP 省略回溯细节）；原文得 “You get it!” 并给出 key 形态提示，本会话未复测。

## 变体与关联

- 关联：[[ctf-reverse-vm-arbitrary-write-rand-seed-bruteforce-orw-shellcode]]、[[ctf-pwn-vm-heap-uaf-largebin-environ-stack-rop]]（VM 逆向类）、[[ctf-reverse-tweakable-aes-round-constant-cancel-key-recovery]] 等。
- 变体：check 归零类可对偶地看作“子集和/DP”；VM 校验若是定长位权（<<i、*7）可反推唯一解或小空间枚举；解密函数需动态 dump（anti-debug 场景先脱壳）。

## 检测与防御

- 防御/出题：校验逻辑应把答案单向哈希化而不是留下可回溯的最大值约束；VM 里混入与输入相关的比较可提高逆向成本。
- 分析：见到“减到 0”先想“总和固定=最大值”；VM 日志按 opcode 归类看数据流比逐条硬跟省力。
