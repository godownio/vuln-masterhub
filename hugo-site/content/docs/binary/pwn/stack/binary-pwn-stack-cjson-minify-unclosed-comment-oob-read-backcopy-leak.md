---
id: binary-pwn-stack-cjson-minify-unclosed-comment-oob-read-backcopy-leak
title: cJSON_Minify 未闭合块注释越过 NUL 继续扫描：相邻栈内存被拷回输入缓冲区后定长回显泄露
type: scenario
domain: binary
path: binary/pwn/stack
technique: cjson-minify-unclosed-comment-oob-read-backcopy-leak
tags:
- pwn
- stack
- cjson
- json
- oob-read
- info-leak
- parser
- stack-leak
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1095
  verified_at: '2026-12-12T22:50:52+08:00'
  notes: 已对照原文全文与17张图片核对：机制与img/04挑战源码（read(buf1,14)+read(buf2,14)->cJSON_Minify(buf1)->write(buf1,14)）及img/05 IDA反编译（块注释扫描while(*jsona&&(*jsona!=42||jsona[1]!=47))++jsona后无条件jsona+=2）一致；img/08 exp运行日志证实两轮分别回显相邻秘密前半this_is_dat与后半a_in_server共22字节。修正PoC第二轮第二段载荷为14字节（/*+12个b，原缺2字节）。未复跑PoC；未设affected_versions（原文未标注）；标题/别名/正文无比赛名。
url: /docs/binary/pwn/stack/binary-pwn-stack-cjson-minify-unclosed-comment-oob-read-backcopy-leak/
draft: false
kb_aliases:
- cJSON_Minify 越界读
- 未闭合块注释泄露
- minify 注释未闭合
- JSON 压缩函数栈泄露
- 相邻栈变量回写泄露
---

## 一句话结论

当程序把攻击者可控的 JSON 输入先交给 `cJSON_Minify`（cJSON 的注释/空白剥离函数）再解析或回显时，构造未闭合的 `/*` 块注释可让 minify 的扫描指针在到达字符串 NUL 后仍被无条件 `+2` 跳过终止符，外层循环继续在输入缓冲区之后的相邻栈内存中扫描，并把那里的字节按普通字符经 `*into++ = *jsona++` 拷回输入缓冲区；程序随后对缓冲区定长回显（或解析后回显字段）即把相邻栈变量（秘密串、flag、指针）泄露给攻击者。

## 原理

- **cJSON_Minify 的原地压缩模型**：读指针 `jsona` 与写指针 `into` 初始都指向输入缓冲区。普通字符走默认分支 `*into++ = *jsona++`（边读边写、原地压缩）；空白直接跳过；`//` 注释扫到行尾；`/*` 注释进入块注释扫描。
- **块注释分支的缺陷**（反编译形态）：

  ```c
  else if (*jsona == '/' && jsona[1] == '*') {
      jsona += 2;
      while (*jsona && (*jsona != '*' || jsona[1] != '/'))
          ++jsona;      /* 找闭合的 "*/"；注释未闭合时停在 NUL */
      jsona += 2;       /* 无条件 +2，未闭合时越过 NUL 两个字节 */
  }
  ```

  扫描循环在两种情况下停止：找到 `*/`，或遇到 NUL（注释未闭合）。但 `jsona += 2` 无条件执行——注释未闭合时，指针被推过 NUL，落到输入缓冲区之后的相邻内存上。
- **越界扫描 + 回写**：外层 `while (*jsona)` 检查的是越界后的这个字节。只要相邻内存不是 0，循环继续；相邻字节不匹配空白/注释/引号时进入默认分支，被 `*into++ = *jsona++` 原样拷回输入缓冲区。`into` 在注释扫描期间不前进，所以拷回的数据从注释起始位置开始覆盖缓冲区（目标落后于源，前向拷贝不会破坏源）。
- **泄露窗口**：扫描在相邻内存遇到第一个 NUL 时终止；程序随后对缓冲区做定长输出（如 `write(1, buf, 14)`）或把压缩后的 JSON 解析并按字段返回，泄露字节即输出。窗口大小由注释长度、注释起始位置与回显长度共同决定，可用两次交互分段读出同一个相邻对象。
- **为什么成立**：minify 的契约是“注释必须以 `*/` 闭合”，实现却没有在“停在 NUL”与“找到 `*/`”之间做区分；同时写指针不回退、越界读到的字节又被当作合法数据写回同一缓冲区，使越界读升级为可观测的信息泄露。寄存器/栈上的相邻对象只要位于输入缓冲区之后且中间无 NUL，就会被扫到。

## 触发条件

- 程序对攻击者可控缓冲区调用 `cJSON_Minify`（常见于 `cJSON_Parse` 前“去注释/压缩”预处理），且缓冲区之后紧邻需要保护的数据（秘密串、flag、指针）。
- 输入缓冲区在读取后以 NUL 截断（例如 `memset` 后 `read` 长度小于缓冲区大小），使扫描能停在 NUL 并由 `+2` 跳过它；相邻内存在这个 NUL 之前存在非零字节。
- 程序对 minify 后的缓冲区做定长输出（`write` 固定长度、`puts(buf)`），或把 minify 结果交给解析器后回显字段——即攻击者能看到压缩结果。
- 注入的 `/*` 必须位于缓冲区中足够靠前的位置，使 `into` 起点位于回显窗口内。

## 利用步骤

1. 逆向定位 `cJSON_Minify` 调用点，记录：缓冲区大小、实际读入长度、回显长度/方式、栈上相邻变量的布局（gdb 查看缓冲区与相邻对象地址差）。
2. 构造输入 = 可控前缀 + `/*` + 注释体。前缀决定 `into` 起点；`/*` 到缓冲区末尾的字节都作为注释被跳过；注释不闭合，扫描停在缓冲区 NUL 后 `+2` 跨入相邻对象。
3. 让相邻对象中的目标字节经默认分支拷回，并使其落在回显长度之内；首轮返回后按实际偏移校准注释长短与起点。
4. 调整注释位置/长度做第二轮，读取同一对象的其余部分（原文示例把 22 字节相邻秘密拆成两段 11 字节读出）。
5. 若 minify 结果还要经过 JSON 解析再回显字段，泄露字节必须落在合法 JSON 语法允许的位置（如字符串值内部），否则解析失败。

## PoC

目标循环每轮读两次 14 字节、`cJSON_Minify(buf1)` 后 `write(1, buf1, 14)`；两次交互分别泄露相邻秘密的前后两段（示例共 22 字节）：

```python
from pwn import *
io = process('./pwn')

io.send(b'aaaaaaaa/*aaaa')   # 第一轮：打开未闭合注释，控制跨过 NUL 后的扫描落点
io.send(b'aaaaaaaa/*bbbb')   # 相邻缓冲区内容参与拼接
leak1 = io.recv(0xb)

io.send(b'aaaaa/*aaaaaaa')   # 第二轮：改变注释起点，读取秘密的后半段
io.send(b'/*bbbbbbbbbbbb')
leak2 = io.recv(0xb)

print(leak1 + leak2)         # 相邻栈上的 22 字节秘密
```

说明：填充字节数与回显偏移需按目标栈布局调整；示例中两个 11 字节窗口拼出相邻栈变量内容。

## 变体与关联

- 变体：缓冲区在堆上时，越界读暴露的是堆数据/堆指针，可作为堆利用的泄露原语。
- 变体：minify 结果被解析后按字段回显时，需要把泄露字节包进合法 JSON 字符串或数字位置。
- 关联：同属 cJSON 解析缺陷的 [[binary-pwn-stack-cjson-unicode-byte-injection-partial-overwrite]]（`\uXXXX` 注入任意字节做栈溢出）、[[binary-pwn-heap-cjson-parse-string-unicode-escape-unbounded-overflow]]（parse_string 长度双算堆溢出）——本卡是“注释剥离越界读回写”的不同原子。
- 与未初始化输出/格式化字符串泄露的区别：不依赖未初始化内存被动输出或格式串，泄露由库函数自身的越界读 + 回写主动完成。

## 检测与防御

- 修复 `cJSON_Minify`：块注释扫描结束后必须判断是否真正找到 `*/`（停在 NUL 时应立即结束处理），且任何情况下写指针不得超过原字符串长度。可对调用方输入强制 NUL 结尾并 fuzz 含未闭合 `/*` 的输入。
- 调用方不要对“压缩后”的缓冲区按固定长度输出；输出用 `strlen` 以外还应校验 minify 返回值/越界状态。优先使用带完整词法校验的成熟 JSON 库，避免自行实现注释剥离。
- 检测特征：代码审计搜索 `cJSON_Minify` 调用点与 `json += 2`/`++jsona; jsona += 2` 型实现；运行时对未闭合注释输入观察越界读与输出长度异常。
