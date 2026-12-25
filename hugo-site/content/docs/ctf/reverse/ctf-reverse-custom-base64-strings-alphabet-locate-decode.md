---
id: ctf-reverse-custom-base64-strings-alphabet-locate-decode
title: 魔改 Base64（换表）逆向：strings 正则从 stripped 静态 ELF 定位 64 字符码表 + 标准 base64 差分确认 + 自定义字典解码
type: scenario
domain: ctf
path: ctf/reverse
technique: custom-base64-alphabet-strings-locate-decode
tags:
- ctf
- reverse
- base64
- custom-alphabet
- strings
- elf
- upx
- custom-encoding
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1351
  verified_at: '2026-12-17T07:50:44+08:00'
  notes: 已对照原文全文与全部 8 张图片核对：upx -d 脱壳（UPX 3.91）、111→DZTb 与标准 base64 MTEx 差分、strings 正则定位 64 字符码表、自定义字典解码结果尾部乱码、末字符非一对一现象（1/a 均 Congratulations）均与原文/截图一致，解码脚本已复算验证；已把原文中的题目名替换为通用占位符 chal 净化；CTF 题无版本区间与 CVE；未执行原文 PoC
url: /docs/ctf/reverse/ctf-reverse-custom-base64-strings-alphabet-locate-decode/
draft: false
kb_aliases:
- 魔改 base64 逆向
- 换表 base64 码表定位
- strings 正则找码表
- 自定义 base64 码表解码
- stripped ELF 自定义 base64
- base64 换表识别
---

## 一句话结论

当去符号（static + stripped）ELF 把命令行参数按自定义 64 字符表做 Base64 编码后与内置串比较时，可用标准 base64 输出做差分确认“换表”，用 `strings <bin> | grep -x '.\{30,\}'` 从 glibc 长字符串噪声中筛出 64 字符码表，再把它当作自定义字典做 Base64 解码还原目标明文。

## 原理

- **换表 Base64**：编码把每 3 字节切成 4 个 6 位索引，再查 64 字符表输出；换表只改变“索引→字符”的对应关系（字符集置换，索引变换不变）。解码时以该 64 字符表为字典（字符→索引）逆映射，等价于把自定义字符翻译回标准表字符再 `b64decode`。
- **差分识别**：未知二进制 `file` 为 x86-64 ELF（static, stripped），`strings` 末尾出现 `UPX!` → `upx -d` 脱壳；脱壳后仍无 main（去符号）。与程序交互：`./chal 111` 输出 `3` / `DZTb` / 内置目标串 / `Try Again :(`；`./chal 1111` 输出 `4` / `DZTbTb==`……输出长度（3 字节→4 字符、4 字节→6 字符+`==`）与 `=` 填充都符合 Base64 形态，但字符与标准结果不同：标准 `echo "111" | base64` 为 `MTExCg==`（注意含换行字节），`echo "1111" | base64` 为 `MTExMQo=`——`111` → `DZTb` 对应标准 `MTEx`（M→D、T→Z、E→T、x→b），可确认是“换表”而非其它编码。手动用多组短输入也能逐步探出部分映射，但更省事的是直接抓码表。
- **定位码表**：静态链接二进制里 glibc 的报错长串会淹没 `strings`，用 `strings chal | grep -x '.\{30,\}' | head` 只保留长度 ≥30 的整行字符串，第一行即 `QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbn/+m1234567890`（64 字符、互不重复、类键盘序的“滚键盘”表）。
- **比较逻辑佐证**：IDA 反编译主逻辑为 `v12 = sub_401BED(argv[1]); ...; v11 = sub_401098(v12, &v3); if (v11) puts("Try Again :("); else puts("Congratulations!");`，&v3 起是打包的内置常量（目标串）。
- **尾部非一对一现象**：以该表解码内置目标串 `ZXFWtmKgDZCyrmC5B+CiVfsyXUCQVfsyZRFzDU4yX2YCD/F5Ih8=` 得到 `flag{Th15_wUz_EaZy_Pe@Zy_L3m0n_SqU33z` 加尾部乱码；且把 `}` 前的字符换成任意字符（`1`、`a` 等）程序都输出 `Congratulations!`，原文指出“编码应是一对一”却未解释。可能原因（推测，未验证）：Base64 尾组存在未用低位比特（padding bits），非规范尾字符可解码出相同字节；或比较/解码对尾部字节不敏感。最终可用 flag 以服务端接受为准（`...SqU33zy}`）。
- **angr 失败**：对 argv 做符号执行（claripy BVS 50*8、explore find 0x402070 avoid 0x402084）跑 2 小时无果，作者怀疑有暗桩；不如先做字符串/码表线索定位。

## 触发条件

- 目标为去符号、可静态链接（常见 UPX 壳）的 ELF 逆向题；对 argv[1] 或 stdin 输入做“类 base64”变换后与内置常量比较。
- 自定义 64 字符码表以明文长字符串存在于二进制中（非加密、非运行时生成）。
- 能本地运行程序观察 I/O（或可从 IDA 伪代码确认比较流程）。

## 利用步骤

1. `file chal` 确认 ELF 64-bit static stripped；IDA 找不到 main；`strings` 尾部见 `UPX!` → `upx -d ./chal` 脱壳。
2. 交互确认入口：`./chal` 输出 `Usage: ./chal flag`，`argv[1]` 为输入；`./chal 111` 输出 `DZTb`、`1111` 输出 `DZTbTb==`。
3. 与标准 base64 对照（`echo "111" | base64` → `MTExCg==`）：字符不同、结构相同 → 判断为换表 base64；`DZTb` ↔ `MTEx` 得到部分映射（M→D、T→Z、E→T、x→b）。
4. 搜码表：`strings chal | grep -x '.\{30,\}' | head`，第一条 64 字符长串 `QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbn/+m1234567890` 即码表（可校验 64 字符互异）。
5. 用支持自定义 dictionary 的 base64 解码实现（或 `str.maketrans` 映射回标准表后 `b64decode`）解码内置目标串，得 `flag{Th15_wUz_EaZy_Pe@Zy_L3m0n_SqU33z...}`（尾部乱码）。
6. 尾部字符不确定时按程序比较逻辑/服务端反馈校正（末尾 `}` 前字符可多值，以服务端接受为准）。
7. 若 strings 找不到码表或解码仍不对，再回头逆向索引变换（异或/加 key）或码表生成逻辑。

## PoC

```bash
# 脱壳 + 定位 64 字符码表
upx -d ./chal
strings chal | grep -x '.\{30,\}' | head
# QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbn/+m1234567890

# 差分确认换表
./chal 111          # 3 / DZTb / 目标串 / Try Again :(
echo "111" | base64       # MTExCg==   （标准 base64，与 DZTb 不同字符）
./chal 1111         # 4 / DZTbTb== / ... / Try Again :(
```

```python
import base64

alphabet = "QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbn/+m1234567890"
std      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
ct       = "ZXFWtmKgDZCyrmC5B+CiVfsyXUCQVfsyZRFzDU4yX2YCD/F5Ih8="

# 换表解码：自定义字符 -> 同索引的标准字符，再标准 base64 解码
plain = base64.b64decode(ct.translate(str.maketrans(alphabet, std)))
print(plain)   # b'flag{Th15_wUz_EaZy_Pe@Zy_L3m0n_SqU33z\x??\x??}'（尾部乱码）
```

```text
# 原文观察：末尾字符非一对一（右花括号前换任意字符程序都输出 Congratulations）
./chal flag{Th15_wUz_EaZy_Pe@Zy_L3m0n_SqU33z}    -> Try Again :(
./chal flag{Th15_wUz_EaZy_Pe@Zy_L3m0n_SqU33z1}   -> Congratulations!   (按原文截图)
./chal flag{Th15_wUz_EaZy_Pe@Zy_L3m0n_SqU33za}   -> Congratulations!
```

## 变体与关联

- 变体：码表在程序中运行时生成/加密时，strings 无效，需要逆向生成逻辑或动态 dump 运行时码表。
- 变体：若程序在查表之外还改了 6 位索引（异或/加 key/轮换表），纯换表字典解码会失败，见 [[ctf-reverse-base64-table-index-mutation]]、[[ctf-reverse-junk-code-tls-callback-base64-table-shuffle-xor]]。
- 变体：没有二进制/码表、只有编码 oracle 时，用 [[ctf-crypto-custom-base64-charset-oracle-recovery]] 的 `AA+X` 探测法还原字符集。
- 关联：[[code-analysis-reverse-crypto-encoding-identification-decrypt]]（逆向中按常量/结构识别编码算法）；[[ctf-misc-base64-padding-bit-stego-recover]]（base64 尾部未用比特）。
- 边界：码表不出现在可读字符串中、换表为位置相关（每位置不同表）、或程序先做压缩/加密再做 base64 时，需要进一步逆向主逻辑；angr 等符号执行在长参数比较题中代价可能很高（本例 2 小时未解）。

## 检测与防御

- 解题核对：解码结果尾部乱码或长度不对时，先确认码表恰好 64 个互异字符、换表方向正确（自定义→标准），再检查是否有索引变换。
- 验证手段：把还原出的明文用同一码表重新编码，应得到原密文（尾部 padding bit 非规范时按前 N-1 字符比对）。
- 防御视角：自定义 Base64 码表只是混淆而非加密，不能用来保护密钥或敏感数据；带换表特征的二进制可用长字符串扫描（`strings` 过滤长度）快速发现码表。
