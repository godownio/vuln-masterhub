---
id: ctf-reverse-pyarmor-oracle-canonical-huffman-container
title: PyArmor 保护程序不脱壳：以受保护程序为黑盒 oracle 用已知输入差分推断自定义哈夫曼容器格式并解出内层文件
type: scenario
domain: ctf
path: ctf/reverse
technique: pyarmor-blackbox-oracle-canonical-huffman-container
tags:
- ctf
- reverse
- pyarmor
- obfuscation
- oracle
- huffman
- canonical-code
- blackbox
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1110
  verified_at: '2026-12-13T03:17:02+08:00'
  notes: 已对照原文及全部11张图片核对；PyArmor 2.7反编译仅剩runtime与加密blob、黑盒喂已知输入识别规范哈夫曼容器（d[1]码长种数、长度计数表、符号表、MSB位流）、解出RIFF WAVE均与原文脚本一致；解码脚本未复跑
url: /docs/ctf/reverse/ctf-reverse-pyarmor-oracle-canonical-huffman-container/
draft: false
kb_aliases:
- PyArmor 不脱壳
- 黑盒 oracle 差分
- 哈夫曼容器识别
- 已知明文推断编码
- 未知二进制格式反推
---

## 一句话结论

题目程序被 PyArmor 加固（Python 2.7，反编译只剩 `pyarmor_runtime()` 与 `__pyarmor__` 加密 blob），硬脱壳成本高时不必还原源码：把程序当作「源文件 → 输出文件」的黑盒 oracle，用不同字符频率的已知明文反复喂入并观察输出，即可从输出头部结构识别出规范哈夫曼编码（码长计数表 + 符号表 + MSB-first 位流），写出解码器还原内层文件。

## 原理

- **PyArmor 挡住的只是「读代码」**：`pyarmor_runtime` 在运行时解密并执行 code object，静态反编译只能拿到运行时代码加载器；但程序作为可执行体仍是完全可用的编解码函数，输入输出行为不受保护。
- **oracle 差分法**：构造字符分布差异明显的输入（如 `abcd`、`aaaaa`、连续重复字符、长串相同字符），观察输出字节的变化规律：若输出头部随字符集大小变化、尾部长度随输入重复度显著缩短，说明是熵编码（高频字符合并成短码）。
- **规范哈夫曼容器结构（本例）**：`d[0]` 跳过，`d[1]=L` 为码长种数，随后 `L` 字节是「码长为 i+1 的码字个数」，再按序 `Σlens` 字节是各符号本身，其后剩余字节为 MSB-first 位流。按规范码规则（相同长度内码字递增、每换一层左移一位）重建码表即可逐位解码。
- **为什么成立**：哈夫曼/规范码只依赖符号频次，加密壳不会改变输出格式；只要能用程序生成任意已知输入对应的输出，格式逆向就退化为对已知明密文对的差分。
- **解码后的二次线索**：解出的内层文件头 `RIFF....WAVEfmt` 表明是 WAV，后续按音频层继续解（见关联卡）。

## 触发条件

- 目标为 PyArmor 或其他商业混淆保护的 Python 程序，静态反编译只能得到运行时 stub/加密 blob。
- 程序功能是「读输入文件、写输出文件」的批处理转换器，可自由喂入已知输入。
- 输出为自定义二进制格式，头部含码长/计数类结构，可反复采样对比。

## 利用步骤

1. 运行程序确认用法（如 `program source_path target_path`），用一组精心构造的 txt（不同字符频率与重复度）分别生成输出 bin。
2. 十六进制对比多个输出：确认头部字段含义（如 byte[1] 为码长种数、随后为各长度码字计数、再为符号序列表）。
3. 用计数器输入（如大量同字符、两种字符交替）验证码字长度分配是否符合哈夫曼最优性，确认是哈夫曼而非固定编码。
4. 按规范码重建码表：`x=0; 对每个长度 i: 重复 lens[i] 次 { code = bin(x).rjust(i+1,'0'); 绑定下一个符号; x+=1 }; x <<= 1`。
5. 把剩余位流按 MSB-first 读入，逐长度匹配码表输出符号，写回解码文件。
6. 检查解码结果的文件头（如 RIFF/WAVE），进入下一层分析。

## PoC

无独立 PoC；文内解码脚本要点：`l=d[1]; lens=d[2:2+l]; p=2+l` 读 `lens` 数量的符号，重建 `code→symbol` 表后把 `d[p:]` 转 MSB-first 位串，循环取最长 `l` 位前缀匹配码表输出。

## 变体与关联

- 变体：头部计数表也可解释为「码长为 i 的个数」而非「i+1」，实现前先用不同符号集输出校验偏移。
- 关联：`ctf-reverse-pyarmor-pyinstaller-custom-xtea-carlotta` 走的是 pyarmor-1shot 硬还原源码路线，本卡是「不脱壳、纯黑盒」路线，两者互补。
- 关联：解出的 WAV 继续按 [[ctf-misc-wav-pcm-window-amplitude-threshold-bitstream]] 处理。

## 检测与防御

- 检测：PyArmor 加壳的 Python 程序把加密 blob 直接传给 `__pyarmor__`；程序目录附带 `pytransform` 运行时与平台目录。
- 防御：商业壳只能提高静态分析成本；真正的秘密（密钥、算法参数）不应只依赖代码混淆，数据格式最好配合完整性校验与二次加密。
