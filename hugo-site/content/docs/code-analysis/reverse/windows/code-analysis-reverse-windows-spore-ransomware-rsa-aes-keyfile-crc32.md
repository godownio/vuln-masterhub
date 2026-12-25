---
id: code-analysis-reverse-windows-spore-ransomware-rsa-aes-keyfile-crc32
title: Spore 勒索密钥模型：每受害机 1024 位 RSA 私钥经 AES-256 加密、AES 密钥经硬编码 RSA 公钥封装写入 .KEY 文件三处存放，逐文件 AES 密钥与 CRC32 写入文件
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: spore-ransomware-rsa-aes-keyfile-per-file-crc32
tags:
- windows
- ransomware
- rsa
- aes
- key-management
- file-encryption
- crc32
- malware-analysis
- upx
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T13:40:30+08:00'
  notes: 已对照原文文字核对：现场生成 1024 位 RSA 密钥对、AES-256 加密 RSA 私钥、硬编码 RSA 公钥封装 AES 密钥、.KEY 三处存放、逐文件前 80 字节 CRC32 与新 AES 密钥加密、路径列表加密存盘、无需 C&C、无 UAC 绕过均与原文一致；原文 30 处截图为空图，卡未依赖图内独有细节；AES 密钥是否再经 RSA 封装原文未明，已在正文注明存疑；affected_versions 原文未标注，不设置。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-spore-ransomware-rsa-aes-keyfile-crc32/
draft: false
kb_aliases:
- Spore 勒索
- Spore 加密方案
- CH775-9FETR-TZTZT-ROTRF.KEY
- .KEY 密钥文件
- 无 C&C 勒索密钥管理
- 1024 位 RSA + AES-256 双层封装
- 逐文件 AES 密钥与 CRC32
- 加密文件路径列表
---

## 一句话结论

Spore 勒索样本在加密前为受害机现场生成 1024 位 RSA 密钥对，用随机 AES-256 密钥加密该 RSA 私钥、再用样本内硬编码的 RSA 公钥加密这把 AES 密钥，两层密文写入 `.KEY` 密钥文件并复制到 `C:\`、用户 Templates 与桌面三处（不上传 C&C）；随后对每个目标文件先取前 80 字节的 CRC32，用新生成的 AES 密钥加密文件内容与 CRC32，再把该 AES 密钥的 CRC 与 AES 密钥写入文件，加密文件路径列表另行加密存盘供解密时调用。

## 原理

- **投递与入口**：邮件投递的 HTA 在临时目录释放 `close.js` 并运行，JS 经多层解密后执行，最终在临时目录运行主 EXE（UPX 2.90 压缩，19,456 字节，编译时间 2017-01-09）。主程序先读 `C:\WINDOWS\system32\ntdll.dll` 的主版本号判断 XP 或以上系统，再取硬盘序列号、以 `m` + 序列号创建互斥量，已存在则退出（单实例）；随后判断命令行是否有 `/u` 参数，无 `/u` 时解密出内置公钥与最终展示的 HTML 勒索页。样本没有 UAC 绕过，Win7 及以上运行会弹 UAC 提权框。
- **为什么能“无需 C&C”**：密钥材料全部落在本地 `.KEY` 文件，而不是回传服务器。攻击者只需持有样本内硬编码 RSA 公钥对应的私钥，就能从受害者提交的 `.KEY` 文件逐层还原密钥；这就是原文所称“完美的密钥管理，无需 C&C 服务器上传密钥”的含义。
- **每受害机密钥封装（三层）**：
  1. 现场生成 1024 位 RSA 公私钥对；
  2. 导出公私钥并拼入计算机信息（时间、计算机名等），对这段做 MD5 哈希；
  3. 生成 AES-256 密钥，用该 AES 密钥加密 RSA 私钥；再用样本内硬编码的 RSA 公钥加密这把 AES 密钥；
  4. 把上述加密数据写入 `.KEY` 密钥文件（原文示例名 `CH775-9FETR-TZTZT-ROTRF.KEY`），并复制到 `C:\`、`C:\Documents and Settings\Administrator\Templates\` 与 `C:\Documents and Settings\Administrator\桌面\` 三处。
- **逐文件加密**：对每个文件先计算前 80 字节的 CRC32；再生成一把新的 AES 密钥，把文件内容与 CRC32 值一起加密；最后计算该 AES 密钥的 CRC，并把 CRC 与 AES 密钥写入文件。目标扩展名列表为 `xls doc xlsx docx rtf odt pdf psd dwg cdrcd mdb 1cd dbf sqlite accdb jpg jpeg tiff zip rar 7z backup`（原文如此，`cdrcd` 疑为 `cdr cd` 的排版粘连），另有四个文件夹不加密（原文未列出名称，截图缺失）。
- **加密范围与解密辅助**：对共享文件同样收集待加密文件；把收集到的待加密文件路径列表加密后保存到文件，供解密时调用。
- **收尾**：显示勒索 HTML 页面；执行命令删除所有卷影副本（原文命令在缺失截图中，常见为 `vssadmin delete shadows /all /quiet`）；执行 `bcdedit /set {default} recoveryenabled no` 禁用自动修复、`bcdedit /set {default} bootstatuspolicy ignoreallfailures` 禁用 Win7 的自动修复；之后感染文件夹快捷方式（另见关联卡）。
- **未定之处**：原文对“把 AES 密钥写入文件”未说明是否再经 RSA 公钥封装，AES 模式（ECB/CBC）与文件内布局也未给出，相关截图未本地化；若每文件 AES 密钥确以明文随密文存放，则无需 RSA 私钥即可解文件，与文中密钥模型矛盾，需以样本动态/静态复核。

## 触发条件

- 目标为 Windows 主机，样本以当前用户权限运行（无 UAC 绕过，Win7+ 需用户同意 UAC 才能获得足够权限）。
- 样本属于 Spore 家族（特征：`.KEY` 密钥文件三处副本、俄语勒索页、文件夹快捷方式感染）。
- 加密目标命中扩展名列表，且不在跳过的四个文件夹内；对共享文件同样生效。
- 分析/取证前提：拿到样本或磁盘/内存痕迹；要还原密钥需要受害者的 `.KEY` 文件与攻击者持有的硬编码 RSA 私钥。

## 利用步骤

1. 在 `C:\`、`C:\Documents and Settings\Administrator\Templates\`、桌面定位 `.KEY` 文件，记录文件名与内容结构（两层密文 + MD5 机器信息）。
2. 在样本中定位硬编码 RSA 公钥与 RSA 1024 密钥生成、AES-256 密钥生成调用，确认“AES 加密 RSA 私钥、硬编码 RSA 公钥加密 AES 密钥、写 .KEY”的顺序。
3. 跟踪逐文件加密：读文件前 80 字节 → 计算 CRC32 → 生成新 AES 密钥 → 加密文件内容与 CRC32 → 计算 AES 密钥 CRC 并写入文件。
4. 核对加密范围：扩展名列表、跳过的四个目录、共享文件收集、加密后的路径列表文件。
5. 观察收尾行为：HTML 勒索页展示、卷影副本删除、`bcdedit` 两条命令、文件夹快捷方式感染。
6. 评估解密可行性：需要硬编码 RSA 公钥对应私钥 → 解出 AES 密钥 → 解出 RSA 私钥 → 解出每文件 AES 密钥（原文未给出解密工具）。

## PoC

原文为样本分析，无武器化 PoC。按原文流程还原的伪代码（仅作分析与检测参考）：

```text
# 1) 每受害机密钥封装
(rsa_pub, rsa_priv) = RSA_GenKey(1024)
blob     = Export(rsa_pub, rsa_priv) + machine_info(time, hostname, ...)
blob_md5 = MD5(blob)
aes_key  = Random(32)                                  # AES-256
enc_priv = AES_Encrypt(aes_key, rsa_priv)              # AES 加密 RSA 私钥
enc_aes  = RSA_Encrypt(HARDCODED_RSA_PUB, aes_key)     # 硬编码 RSA 公钥加密 AES 密钥
write_keyfile(r"C:\<ID>.KEY", enc_priv, enc_aes, blob_md5)
copy_to(r"C:\Documents and Settings\Administrator\Templates\<ID>.KEY")
copy_to(r"C:\Documents and Settings\Administrator\桌面\<ID>.KEY")

# 2) 逐文件加密
crc    = CRC32(file_data[0:80])                        # 只算前 80 字节
fk     = Random(32)                                    # 每文件新 AES 密钥
cipher = AES_Encrypt(fk, file_data + crc)
write(file, cipher + CRC32(fk) + fk)                   # 原文：把 AES 密钥的 CRC 与 AES 密钥写入文件

# 3) 加密路径列表（供解密时调用）
write(encrypted_path_list_file, AES_Encrypt(key, collected_paths))
```

说明：原文未给出 AES 模式与密文布局，`write(file, cipher + CRC32(fk) + fk)` 仅为按原文语句的最小示意；若实际样本中该 AES 密钥是经 RSA 公钥封装后写入，则按 `RSA_Encrypt(rsa_pub, fk)` 处理。

## 变体与关联

- 密钥模型对比：[[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]]（全局 RSA → 预置受害者 RSA → 每文件 AES）、[[code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap]]（现场生成受害者 RSA、攻击者公钥封装私钥）、[[code-analysis-reverse-windows-cryptnet-hybrid-encryption-rsa-wrapped-aes-key-iv]]（每文件随机 AES + RSA 封装附文件尾）、[[code-analysis-reverse-windows-wannacry-twnry-encrypted-dll-rsa-keywrap-files]]、[[code-analysis-reverse-windows-sage-ransomware-three-party-curve25519-chacha20]]。Spore 的差异点是把受害者 RSA 私钥用 AES 加密、AES 密钥用硬编码 RSA 公钥封装，两层密文落到本地 `.KEY` 文件（三处副本）而非回传 C&C，并用文件前 80 字节 CRC32 参与每文件加密。
- 同篇其他卡：[[code-analysis-reverse-windows-spore-ransomware-folder-shortcut-lnk-cmd-type-tmp-reexec]]（文件夹快捷方式感染复发）、[[defense-hardening-windows-ransomware-mutex-disk-serial-immunization]]（互斥量免疫）、[[code-analysis-reverse-windows-spore-ransomware-one-byte-docx-crash-decoy]]（1 字节 docx 崩溃诱饵）。
- 变体：扩展名列表与跳过目录随版本变化；`/u` 参数分支（原文未说明，疑似解密/卸载）；无 UAC 绕过、Win7+ 弹 UAC。
- 边界：`.KEY` 文件与硬编码 RSA 私钥是解密必需；仅凭样本无法解密（若每文件 AES 密钥未以明文存放）。

## 检测与防御

- 文件侧：`C:\` 根目录、`Templates`、桌面出现 `<随机ID>.KEY`（如 `CH775-9FETR-TZTZT-ROTRF.KEY`）；出现勒索 HTML 页；扩展名列表内文件被改写；出现加密的路径列表文件。
- 进程侧：读取 `ntdll.dll` 版本、查询硬盘序列号、创建 `m<序列号>` 互斥量；`vssadmin delete shadows`、`bcdedit recoveryenabled`、`bcdedit bootstatuspolicy` 进程创建；Win7+ 出现 UAC 弹框。
- 防御：离线/不可变备份；限制普通用户写 `C:\` 根目录；保留 `.KEY` 文件、样本与内存镜像供取证；EDR 对 `bcdedit`/`vssadmin` 组合与互斥量命名告警；互斥量免疫见关联卡。
