---
id: code-analysis-reverse-windows-16bit-watcom-reuse-getcompressedimage-hbitmap-bmp
title: 复用 16 位 DLL 导出函数解压私有图像：Open Watcom 16 位程序构造参数块调 GETCOMPRESSEDIMAGE 得 HBITMAP，GetDIBits+halloc+_dos_write 分块存 BMP
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: 16bit-dll-export-reuse-watcom-getcompressedimage-hbitmap-to-bmp
tags:
- reverse
- code-reuse
- 16bit
- ne
- openwatcom
- dll-export
- hbitmap
- getdibits
- halloc
- bmp
- msdos
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1388
  verified_at: '2026-12-19T16:58:53+08:00'
  notes: 已读全文 content.md 并逐张读全部 22 张图核对：GETCOMPRESSEDIMAGE 反汇编参数布局(图16：hbitmap -4、bitmap_mem_handle -2、ret_val_far_pointer 6、screen_height 0Ah、screen_width 0Eh、image_size 12h、offset 16h、unk_structure_ptr 1Ah、retf 18h)、_LLSEEK/read_and_unpack_image/get_palette_handle/create_bitmap/_GLOBALFREE 流程(图17/19/20)、save_bitmap 的 GetDIBits+halloc+_dos_creat/_dos_write 0x8000 分块代码与 ImageFileData 结构、decrypt_image 包装，均与原文及截图一致；ImageFileData 字段语义为按反汇编归纳且卡内已注明需按版本核对；无版本信息未设 affected_versions；dedup 仅与同篇定位卡 related 非同链。
url: /docs/code-analysis/reverse/code-analysis-reverse-windows-16bit-watcom-reuse-getcompressedimage-hbitmap-bmp/
draft: false
kb_aliases:
- 16 位 DLL 导出函数复用
- Open Watcom 调用 16 位 DLL
- GETCOMPRESSEDIMAGE 复用
- HBITMAP 转 BMP 保存
- halloc __huge 指针
- _dos_write 0x8000 分块
- GetDIBits 保存位图
---

## 一句话结论

目标私有图像格式的解压/显示逻辑藏在 16 位 NE DLL（FNAUTIL2.dll）的导出函数 `GETCOMPRESSEDIMAGE` 里；不必重写算法，用 Open Watcom C 编译一个 16 位调用程序：以 `O_RDONLY | O_BINARY` 打开图像数据文件、填好参数块（`ImageFileData` 结构 + 文件句柄）并传入图像偏移与大小，调用该导出函数拿回 `HBITMAP`，再用 `GetDIBits` 把位图转成 `BITMAPINFO`（8bpp 256 色调色板）+ 像素，`halloc` 分配突破 64KB 限制的 `__huge` 缓冲，最后 `_dos_creat`/`_dos_write` 按 ≤0x8000 字节分块写成 BMP 文件。

## 原理

- **为什么写 16 位程序**：要复用的目标 DLL（FNAUTIL2.dll）是 16 位的，调用方也必须是 16 位；原文选用 Open Watcom C 编译。
- **目标函数原型与调用约定**：反汇编给出 `int __stdcall __far GETCOMPRESSEDIMAGE(...)`，栈帧局部变量 `hbitmap=word ptr -4`、`bitmap_mem_handle=word ptr -2`，参数（相对 bp）`ret_val_far_pointer=dword ptr 6`、`screen_height=dword ptr 0Ah`、`screen_width=dword ptr 0Eh`、`image_size=dword ptr 12h`、`offset=dword ptr 16h`、`unk_structure_ptr=dword ptr 1Ah`；`retf 18h` 表明确实是 16 位远返回，6 个 4 字节参数共 0x18 字节。
- **函数内部流程（据反汇编/控制流图）**：`_LLSEEK(handle, 0, offset)` 定位到图像；`read_and_unpack_image(handle, image_size)` 解压读到内存句柄 `bitmap_mem_handle`；`sub_1808A(screen_width, screen_height, ...)` 按目标屏幕尺寸调整；`get_palette_handle(bitmap_mem_handle)` 用 `CreatePalette` 建调色板；`create_bitmap(palette_handle, bitmap_mem_handle)` 即 `CreateDIBitmap` 生成 `HBITMAP`；然后 `_GLOBALFREE(bitmap_mem_handle)` 释放解压缓冲，通过远指针 `les bx,[bp+ret_val_far_pointer]; mov es:[bx],ax` 写回成功标志并返回 `hbitmap`。
- **HBITMAP 落盘为 BMP**：`GetDIBits` 第一次调用（bits=NULL）取 `BITMAPINFOHEADER`（`biSizeImage` 等）；`halloc(lpbi->bmiHeader.biSizeImage, 1)` 申请 `__huge` 缓冲（`halloc` 返回带 `__high` 属性的指针，可大于 64KB）；置 `biBitCount=8`、`biCompression=0` 后第二次 `GetDIBits` 把像素拷进缓冲；写 `BITMAPFILEHEADER`（`bfType=0x4D42` "BM"、`bfSize`、`bfOffBits`）+ `BITMAPINFO`（header + 256 个 RGBQUAD）+ 像素。
- **64KB 坑**：`_dos_write` 单次不能写 >64KB，所以像素循环按 `block_size=0x8000` 分块，最后一块取剩余长度；文件用 `_dos_creat(name, _A_NORMAL, &fd)` 创建、`_dos_close` 关闭。
- **工具链细节**：16 位 far 调用与结构体布局（`long` 在 16 位下仍是 32 位，用 Watcom 时按 32 位 long 计算）；`ImageFileData { long unk_1; long unk_2; int unk_3; int mcimage; }` 结构就是反汇编里 `unk_structure_ptr` 指向的块，首字段（或 `es:[si]` 处）要填文件句柄 `mcimage`。

## 触发条件

- 已通过断点回溯/导出表定位到 16 位 DLL 的导出函数及其参数布局（见关联卡）。
- 有 Open Watcom C 等能产出 16 位 DOS/Windows 可执行文件的编译器。
- 目标程序依赖的 16 位 DLL 与其数据文件（图像数据 + 索引/偏移）可得且可读；在 NTVDM/DOS 环境能运行调用程序。

## 利用/分析步骤

1. 反汇编导出函数确认栈参数布局与调用约定（`__stdcall __far`、参数个数、`retf 18h`）。
2. 写 16 位 C 调用程序：定义 `ImageFileData`；`open(mcimage_path, O_RDONLY | O_BINARY)`；按偏移/大小填结构并调用导出 `GETCOMPRESSEDIMAGE`（原文函数名为 `decrypt_image` 包装），拿到 `HBITMAP`。
3. 调 `save_bitmap(hbitmap, out_path)`：`calloc` 出 `256*4 + sizeof(BITMAPINFOHEADER)` 的 `BITMAPINFO`；`GetDIBits(dc, bitmap, 0, 0, NULL, lpbi, DIB_RGB_COLORS)` 取 header；`halloc(biSizeImage, 1)` 申请像素缓冲；设 `biBitCount=8`、`biCompression=0` 后再调 `GetDIBits(..., biHeight, bits, lpbi, DIB_RGB_COLORS)`。
4. `_dos_creat` 建文件，写 `BITMAPFILEHEADER`（`0x4D42`）、`lpbi`、再按 0x8000 分块 `_dos_write` 像素数据；`_dos_close`，`hfree`/`free`。
5. 读偏移/大小可从索引结构（如 MCData.idx 的 `image_offset` 字段）或 Process Monitor 观察到的 `ReadFile` 偏移取得。

## PoC

```c
typedef struct {
    long unk_1;
    long unk_2;
    int unk_3;
    int mcimage;
} ImageFileData;

HBITMAP decrypt_image(char* mcimage_path, unsigned long enc_image_offset,
                      unsigned long enc_image_size) {
    int mcimage = open(mcimage_path, O_RDONLY | O_BINARY);
    if (mcimage == -1) {
        printf("ERROR: cannot open mcimage '%s'\n", mcimage_path);
        return NULL;
    }
    /* ImageFileData data = { ...; mcimage }; 调 FNAUTIL2 导出 GETCOMPRESSEDIMAGE */
    ...
}
```

```c
int save_bitmap(HBITMAP bitmap, char* dec_image_path) {
    HDC dc = GetDC(NULL);
    unsigned lpbi_size = 256 * 4 + sizeof(BITMAPINFOHEADER);
    BITMAPINFO* lpbi = (BITMAPINFO*)calloc(1, lpbi_size);
    lpbi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    lpbi->bmiHeader.biPlanes = 1;
    ret_val = GetDIBits(dc, bitmap, 0, 0, NULL, lpbi, DIB_RGB_COLORS);
    void __huge* bits = halloc(lpbi->bmiHeader.biSizeImage, 1);
    lpbi->bmiHeader.biBitCount = 8;
    lpbi->bmiHeader.biCompression = 0;
    ret_val = GetDIBits(dc, bitmap, 0, (WORD)lpbi->bmiHeader.biHeight, bits, lpbi, DIB_RGB_COLORS);
    _dos_creat(dec_image_path, _A_NORMAL, &dec_image);
    BITMAPFILEHEADER file_header = {0};
    file_header.bfType = 0x4D42; /* "BM" */
    file_header.bfSize = sizeof(BITMAPFILEHEADER) + lpbi_size + lpbi->bmiHeader.biSizeImage;
    file_header.bfOffBits = sizeof(BITMAPFILEHEADER) + lpbi_size;
    _dos_write(dec_image, &file_header, sizeof(BITMAPFILEHEADER), &bytes_written);
    _dos_write(dec_image, lpbi, lpbi_size, &bytes_written);
    DWORD i = 0;
    while (i < lpbi->bmiHeader.biSizeImage) {
        WORD block_size = 0x8000;
        if (lpbi->bmiHeader.biSizeImage - i < 0x8000)
            block_size = (WORD)(lpbi->bmiHeader.biSizeImage - i);
        _dos_write(dec_image, (BYTE __huge*)bits + i, block_size, &bytes_written);
        i += block_size;
    }
    _dos_close(dec_image);
    hfree(bits);
    free(lpbi);
    return 1;
}
```

## 变体与关联

- 定位该导出函数的过程（16 位 NE WinDbg 断点回溯 + 字节序列搜 DLL）见 [[code-analysis-reverse-windows-16bit-ne-windbg-api-breakpoint-caller-dll]]。
- 同类“复用目标函数”思路（32/64 位汇编/机器码复用）见 [[code-analysis-reverse-assembly-function-reuse-nasm-object-gcc-link-keygen]]、[[code-analysis-reverse-machine-code-so-reuse-cross-bitness]]；本卡是“16 位 DLL 导出直接链接调用”的旧环境变体。
- 边界：须与目标 DLL 同位数（16 位）且调用约定（far/stdcall）匹配；结构字段偏移（`unk_1/unk_2/unk_3/mcimage`）是从反汇编归纳出来的，版本不同需重新核对；`_dos_write` 超过 64KB 必须分块、缓冲区用 `halloc` 的 `__huge` 指针。

## 检测与防御

- 这是对遗留闭源软件数据格式的逆向与代码复用（数据提取/互操作分析），非针对在线服务的攻击；防御视角：依赖“格式不公开 + 16 位遗留编译”并不能保护数据，导出函数可被任意 16 位程序当黑盒调用。
- 若需限制：对数据文件使用带密钥的加密（而非仅自研压缩）、校验调用方；但根本上应假定本地私有格式可被逆向复用。
