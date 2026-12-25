---
id: web-php-ffi-parser-size-overread-leak-bss-password
title: PHP FFI 解析共享库长度越界读：FFI::string 按 0x130 读 0x100 缓冲区泄露相邻 .bss 密码（off-by-null 改指针低位变体）
type: scenario
domain: web
path: web/php
technique: php-ffi-shared-lib-size-overread-bss-password
tags:
- php
- ffi
- shared-library
- overread
- bss
- off-by-null
- information-disclosure
- password-leak
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1277
  verified_at: '2026-12-14T23:55:11+08:00'
  notes: 已对照原文与 51 张图片（img_small 逐张）核对：第一版 _frame_data[0x100]（.bss 0x92c0）与 _passwd[0x130]（0x93c0）相邻，PHP if(size>0x130) size=0x130 后 FFI::string(data,0x130) 越界 0x30 泄露密码（响应 artist 尾部，图26）；memcpy 长度被 gcc 优化为 frame_size%0x100；第二版 0x70 缓冲区 strlen<=0x70 后 strcpy off-by-null 把指针 0x9320 变 0x9300 指向 mem_mpasswd（图51）；原文未标注受影响版本，无 affected_versions；已将卡片中 0x310 示例改为原文 0x300；dedup=1 为自身匹配，其余 new
url: /docs/web/php/web-php-ffi-parser-size-overread-leak-bss-password/
draft: false
kb_aliases:
- PHP FFI 越界读泄露密码
- FFI::string 越界读
- FFI 共享库 size 设计不当
- PHP FFI .bss 泄露
- FFI off-by-null 指针低位
- FFI::string length overflow read
---

## 一句话结论

PHP 通过 FFI 调用 C 解析库时，若 PHP 侧信任结构体返回的 `size` 并直接 `FFI::string($result->data, $result->size)`，而 C 侧实际缓冲区只有 0x100、返回的 size 可被输入（如 MP3 帧长度）抬到 0x130，就会越界读出缓冲区之后 0x30 字节——正好落在同一共享库 `.bss` 中相邻存放的管理员密码；另一版本用 `strlen<=0x70` 校验后 `strcpy` 产生 off-by-null，把保存的数据指针低字节从 0x20 清成 0x00（0x9320→0x9300），使 FFI 指针改指向相邻密码缓冲区，达到同样的泄露效果。

## 原理

- **FFI 边界不校验长度**：`FFI::string($ptr, $size)` 会从 `$ptr` 复制 `$size` 字节生成 PHP 字符串（省略 size 才按 `\0` 截断）。“缓冲区多大”是 C 库内部约定，PHP 侧完全不知道；只要 `$size` 可被攻击者输入影响或超出实际分配，就会越界读。
- **size 来自解析器输入**：应用把 `$result->size` 限制为 `min(size, 0x130)` 后原样交给 `FFI::string`。解析库的 `struct Frame { int size; char *data; }` 中 `size` 取自 MP3 TIT2/TPE1 帧头的 4 字节 Size 字段；把它设为 >0x130（原文帧 Size 为 0x300），PHP 侧就按 0x130 读取。
- **C 侧缓冲区与拷贝长度不一致**：`_frame_data[0x100]` 位于 `.bss`，C 代码 `memcpy(frame_data, ... )` 的长度由编译器优化成 `frame_size % 0x100`（unsigned char 截断，即取低 8 位），但返回给 PHP 的 `frame_size` 是原始帧长度。于是 PHP 按 0x130 读 0x100 的 `_frame_data`：偏移 0x100 起的 0x30 字节就是紧邻的 `_passwd[0x130]`（`.bss` 中 `_frame_data` 0x92c0、`_passwd` 0x93c0，相隔 0x100）；`_passwd` 由 `check_password` 从 `config/*.passwd` 读出，即管理员密码，长度不足 0x30，被原样带进响应（如 `artist` 字段 base64 前的内容）。
- **off-by-null 变体**：把缓冲区缩到 0x70 后，代码用 `strlen(data) <= 0x70` 判断再 `strcpy`——`strlen` 不计结尾 `\0`，长度恰好 0x70 时 `strcpy` 多写一个 `\0` 越界一字节；该字节落在保存的指针/栈帧指针低字节上，把地址 0x…9320 变成 0x…9300（相邻的 `mem_mpasswd`），FFI 返回的 data 指针随之指向密码缓冲区，`FFI::string` 直接读出密码。
- **为什么可复现**：`.bss` 布局固定（无 PIE 也可、有 PIE 时相对偏移不变），相邻全局变量在链接期确定；攻击者只需构造满足帧长度/内容长度的 MP3（ID3 头 + TIT2/TPE1 帧），把长度字段控制在目标区间即可。

## 触发条件

- PHP 7.4+ 启用 FFI，应用用 FFI 调外部共享库解析用户上传文件（图片/音频/文档等），并把解析出的 `size`/`data` 用 `FFI::string` 转成 PHP 字符串。
- 解析库存在“缓冲区大小 < PHP 可读取长度”或 off-by-null 等边界问题；size 字段由输入可控或与 C 实际写入长度不一致。
- 敏感数据（密码/密钥）以全局变量形式放在同一共享库 `.bss` 且与可越界缓冲区相邻（如从 config 文件读入的密码）。
- 上传/解析接口可被普通用户或已注册用户访问（原文先注册普通账号，上传音乐触发解析）。

## 利用步骤

1. 获取共享库：通过文件读取（如分享/下载接口的路径穿越或 base64 路径）下载 `parser.so`，用 IDA 看 `parse`/`init_proc`/`read_title` 与 `.bss` 布局（`_frame_data`、`_passwd` 的相对偏移）。
2. 构造输入文件：按解析器格式（如 ID3v2：`ID3` 头 + `TIT2`/`TPE1` 帧头 10 字节 = ID[4]+Size[4]+Flags[2] + 内容）设置 Size 字段为大于上限的值（原文为 0x300），内容填充到预期长度。
3. 触发解析：通过上传接口提交文件，让应用调用 `FFI::cdef` 的 `parse(..., "artist"/"title", file)` 并对结果 `FFI::string(data, size)`。
4. 读取响应中对应字段（title/artist/album）的 base64/明文，越界部分即 `.bss` 中相邻 `_passwd`（管理员密码）；解 base64 后截取密码段。
5. off-by-null 变体：把内容长度精确设为 0x70（buf 0x70 + strlen 校验 <=0x70 + strcpy 多写 `\0`），使指针低字节 0x20→0x00 指向 `mem_mpasswd`，再用同样上传请求读密码。
6. 用泄露的管理员密码登录后台，进入要求管理员权限的功能（如固件上传）继续后续利用。

## PoC

```python
# 构造 MP3：ID3 头 + TIT2/TPE1 帧，Size 字段 > 0x130（原文为 0x300）
music  = preset_music[:0x6] + b"\x00\x00\x03\x00" + preset_music[0x0a:0x53]
music += b"\x00\x00\x03\x00" + b"\x00\x00\x03" + b"a" * 0x300 + b"\x00"
# 上传后应用: size=min(frame_size,0x130)=0x130; FFI::string(frame_data,0x130)
# 偏移 0x100 之后的 0x30 字节 = .bss 相邻 _passwd（管理员密码）
```

```text
# 混淆版：内容长度恰为 0x70 触发 strcpy off-by-null（strlen 不计 '\0'）
# 指针低字节 0x20 -> 0x00：0x9320(mem_mframe_data) -> 0x9300(mem_mpasswd)
```

说明：原文两个版本分别演示两种泄露：第一版 `_frame_data[0x100]` + PHP 上限 0x130 的越界读（响应 artist 字段尾部出现密码）；第二版 `mem_mframe_data[0x70]` + `strlen<=0x70` 后 `strcpy` 的 off-by-null 指针改向。具体偏移/帧结构随目标库调整，需以附件 so 的 `.bss` 与解析代码为准。

## 变体与关联

- **sink 延伸**：若解析库存在越界写（如 off-by-null 覆盖相邻函数指针/GOT），可继续升级为控制流劫持；本卡聚焦“通过 FFI::string 泄露相邻内存机密”。
- **同类 FFI 风险**：[[web-php-rce-disable-functions-ffi-cdef-system]]（FFI 声明 libc system 执行命令）、[[web-php-rce-ffi-cdef-uploaded-shared-library-constructor]]（上传 ELF 由 FFI 加载执行）。
- **前置文件读取**：下载 `parser.so` 常用路径穿越/编码绕过读文件，见 [[web-generic-file-inclusion-encoded-dotdot-predecode-blacklist-bypass]]、[[web-generic-file-inclusion-base64-filename-traversal-download]]。
- **边界**：PHP 侧对 `FFI::string` 的 size 做 ≤ 缓冲区的严格校验、C 库缓冲区与 secret 不相邻或 secret 长度超泄露窗口、编译器/布局不同时均可能失败；FFI 未启用时不成立。

## 检测与防御

- **修复**：PHP 侧不要信任 C 结构体返回的 size——按 `min(size, sizeof(buffer))` 或在库接口里由 C 侧限制；避免把敏感 secret 放在共享库 `.bss` 与可越界缓冲区相邻；C 侧长度校验用 `sizeof` 且保证 `strlen`/`strcpy` 不越界（`strlcpy`/`memcpy` + 显式 `\0` 空间），warnings 开启 `-D_FORTIFY_SOURCE=2`。
- **检测**：上传的媒体文件帧长度字段异常（>0x130、%0x100 关系异常）；接口响应中出现可打印的密码/配置内容；同一用户短时间内大量上传不同长度文件探测；共享库是否导出敏感全局符号。
- **防御性审计**：凡是通过 FFI/ctypes 跨语言调用的第三方解析库，统一审计“结构体 size 字段 vs 后端缓冲区”的一致性及 `FFI::string` 读取上限。
