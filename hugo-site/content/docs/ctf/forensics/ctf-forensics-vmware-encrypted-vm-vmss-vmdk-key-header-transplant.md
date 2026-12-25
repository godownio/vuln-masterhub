---
id: ctf-forensics-vmware-encrypted-vm-vmss-vmdk-key-header-transplant
title: VMware 加密虚拟机文件组修复：vmss 改名配 vmem、vmdk 密钥头移植后移除加密取明文内存镜像
type: scenario
domain: ctf
path: ctf/forensics
technique: vmware-encrypted-vm-vmss-vmdk-key-header-transplant-deencrypt
tags:
- ctf
- forensics
- vmware
- vmss
- vmdk
- vmem
- encryption
- memory
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V881
  verified_at: '2026-11-17T00:35:31+08:00'
  notes: 已对照原文与 01-24 图核对：加密 vmx 四字段、vmss/vmem 同基名、pyvmx-cracker 504 候选命中 1q2w3e4r、新建加密 VM 默认参数、bin02 0x470 与 vmdk 0x200 密钥头移植、移除加密取明文 vmem；未实际复跑 VMware/pyvmx-cracker。
url: /docs/ctf/forensics/ctf-forensics-vmware-encrypted-vm-vmss-vmdk-key-header-transplant/
draft: false
kb_aliases:
- VMware 加密虚拟机文件组还原
- vmss 与 vmem 文件名对应
- vmdk 加密头部替换
- 移除加密取明文 vmem
- 加密虚拟机取证恢复
---

## 一句话结论

拿到 VMware 加密虚拟机的碎片文件（加密 vmx、被改名的 vmss、缺少或损坏密钥头的 vmdk）时，先用加密 vmx 离线爆破出启动口令，再把 vmss 按「与 vmem 相同基名」改名、用同口令同参数新建一台加密虚拟机得到可用的加密 vmdk，并把原盘的 `vmware:key/list` 密钥头移植过去，最后在 VMware 中用口令「移除加密」，即可把加密的 vmem 还原为可直接交给 Volatility 分析的明文内存镜像。

## 原理

- **文件组构成**：VMware 挂起虚拟机的状态由 vmx（配置）、vmss（挂起状态快照）、vmem（内存页文件）和 vmdk（磁盘）共同保存。vmss 必须与 vmem 使用相同基名（如 `mem_secret-963a4663.vmss` 与 `mem_secret-963a4663.vmem`），VMware 才认为两者属于同一台虚拟机、能恢复挂起状态。
- **加密 vmx 的结构**：启用虚拟机加密后，vmx 只保留 `.encoding`、`displayName`、`encryption.keySafe`、`encryption.data` 等字段；keySafe 形如 `vmware:key/list/(pair/(phrase/...pass2key...PBKDF2...HMAC-SHA-1...AES-256...rounds 10000...salt...))`，是口令经 PBKDF2 派生再用 AES-256 包装的密钥材料，可离线按字典逐条派生比对，不需要启动虚拟机。
- **加密 vmdk 的密钥头**：加密磁盘的头部（`KDMV` 稀疏头之后）带有磁盘类型（如 `lsilogic`）和 `vmware:key/list/(pair/(null/%3cVMWARE%2dEMPTYSTRING%3e...))` 形式的磁盘密钥列表。VMware 恢复挂起状态时会用 vmx keySafe 里的密钥去解密 vmdk 的密钥列表，两者不一致或密钥头缺失，即使口令正确也无法打开。
- **为什么需要头部移植**：出题人常把 vmdk 密钥头单独切走或改写，只留 vmx 尾部一段冗余数据。用同一口令、同一磁盘参数新建的加密虚拟机自带一份结构完整但密钥随机的 vmdk 头部；把原盘密钥头（从冗余数据中提取的 `lsilogic` + `vmware:key/list/...` 区块）替换到新 vmdk 对应偏移，磁盘密钥列表就与 vmx 的 keySafe 重新配对，挂起虚拟机才能加载。
- **移除加密得到明文 vmem**：在 VMware 中执行「移除加密」并用口令解密后，vmx/vmdk/vmem 会写回明文，vmem 即为可用 Volatility 分析的内存镜像。关键约束是**绝不能开机或继续运行**挂起虚拟机——恢复运行态会把 vmss 合并进系统并删除 vmem，原始内存证据随之丢失。
- **恢复挂起画面的取证价值**：挂起状态恢复后可直接看到虚拟机挂起瞬间的桌面与弹窗（题中直接从恢复画面读出了 MessageBox 内容），这是内存/快照类取证的附加证据。

## 触发条件

- 获得一组 VMware 虚拟机文件或其碎片（加密 vmx、被改名的 vmss、缺失/截断的 vmdk、vmem），且能判断它们属于同一台虚拟机。
- 能运行与文件版本匹配的 VMware Workstation（或 Player/ESXi 对应工具）与 pyvmx-cracker 等离线爆破工具，并准备合适字典。
- 授权取证或 CTF 环境；操作前已备份原始文件。

## 利用步骤

1. **识别文件组**：加密 vmx 含 `.encoding`/`displayName`/`encryption.keySafe`/`encryption.data` 四类字段；vmss 头部有固定魔数与版本字段（与正常挂起虚拟机的 vmss 逐字节对比）；vmdk 头部含 `KDMV`、`lsilogic` 以及 `vmware:key/list`。示例中 `Encryption.bin01` 与真实 vmss 头部一致，`Encryption.bin02` 为加密 vmx 且尾部附加了 vmdk 密钥头区块。
2. **修复改名**：把 vmss 重命名为与 vmem 相同基名；对照同版本正常 vmx，补回被删除的通用配置字段（以实际文件逐行对照为准）。
3. **离线爆破口令**：`python3 pyvmx-cracker.py -v mem_secret.vmx -d wordlist.txt`，读取 keySafe 信息（PBKDF2-HMAC-SHA-1/AES-256/salt）并命中口令。示例在 504 个候选内得到 `1q2w3e4r`。
4. **构造可配对的 vmdk**：按原文默认配置（如 1GB 内存、2 CPU、NVMe 60GB 磁盘）新建虚拟机，用同一口令加密，得到一份带完整加密头的 vmdk。
5. **移植密钥头**：在加密 vmx 尾部冗余数据中定位原盘密钥头（示例 `Encryption.bin02` 偏移约 `0x470`）与加密 vmdk 头部对应区块（示例 vmdk 偏移约 `0x200`），把原盘 `lsilogic` + `vmware:key/list/...` 区块替换到新 vmdk 的对应偏移。
6. **打开并移除加密**：把修复后的 vmdk 放回文件组，用口令打开挂起状态的虚拟机，确认能恢复到挂起画面后，进入 虚拟机设置 → 选项 → 访问控制 → 移除加密，输入口令完成解密。
7. **保护 vmem**：全过程不要开机/继续运行虚拟机；解密完成后目录中的 vmem 即为明文内存镜像。
8. **后续分析**：用 Volatility3 `windows.info` 确认内核版本与位数，再选择对应 Volatility2 profile 或继续用 Volatility3 分析。

## PoC

```bash
# 查看 vmss 头部魔数与版本字段（可与正常挂起虚拟机的 vmss 对比）
xxd -l 64 Encryption.bin01

# 确认加密 vmx 字段与 vmdk 密钥头关键字
grep -aE "encryption.keySafe|encryption.data|vmware:key/list" mem_secret.vmx

# 定位 vmdk 密钥头区块（KDMV 稀疏头之后；偏移以实际文件为准）
xxd -s 0x200 -l 0x200 mem_secret.vmdk
xxd -s 0x470 -l 0x200 Encryption.bin02

# 离线字典爆破加密 vmx 口令
python3 pyvmx-cracker.py -v mem_secret.vmx -d wordlist.txt
```

无完整一键 PoC；上述为最小化关键步骤，vmdk 头部替换需按实际偏移用十六进制编辑器完成。

## 变体与关联

- 仅有 vmx 加密、vmdk 密钥头完整时，爆破口令后直接打开虚拟机并移除加密即可，见 [[ctf-forensics-vmware-vmx-encrypted-vm-dictionary-crack]]。
- 若拿到的是未加密的挂起快照（vmss/vmem），可用 vmss2core 把快照转成 crash dump 再分析，见 [[pentest-lateral-movement-vcenter-snapshot-vmss2core-windbg-mimikatz-lsass-hash]]。
- 同类全盘加密场景：VirtualBox 加密 VDI 需转 LUKS 或破解 keystore（见 [[ctf-forensics-vbox-vdi-keystore-luks-dictionary-crack]]）；BitLocker/TrueCrypt 可从内存提取密钥后挂载（见 [[ctf-forensics-bitlocker-fvek-memory-dislocker-mount]]、[[ctf-forensics-truecrypt-memory-key-mount]]）。
- 边界：强随机口令无法字典覆盖；vmdk 密钥头缺失且无冗余副本时，即使有口令也无法解密磁盘数据；版本不匹配的 VMware 可能拒绝打开或写坏文件头部。

## 检测与防御

- 取证侧：操作前备份全部原始文件并记录哈希；改名与头部移植前记录偏移、原始字节与工具版本；取证机上不要直接「开机」挂起虚拟机，避免 vmem 被删除。
- 防护侧：加密虚拟机使用高强度随机口令并定期轮换；含敏感数据的 vmx/vmdk/vmss/vmem 限制访问并审计外发；加密 VM 文件一旦外泄，应视为口令可被离线爆破、磁盘与内存内容均可恢复。
