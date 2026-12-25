---
id: code-analysis-reverse-windows-arbitrary-object-directory-creation-appinfo-createappcontainertoken-redirect
title: Windows 任意对象目录创建原语（AppInfo/CreateAppContainerToken）：服务未模拟用户以 SYSTEM 在 AppContainerNamedObjects 下建带用户完全访问 SD 的对象目录，删改其中的对象管理器符号链接把创建位置重定向到任意命名空间路径，并抢在 NtCreateLowBoxToken 失败删除前开句柄保活
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: appinfo-createappcontainertoken-arbitrary-object-directory-creation-redirect
tags:
- windows
- object-manager
- appcontainer
- appinfo
- createappcontainertoken
- ntcreatelowboxtoken
- privilege-escalation
- symbolic-link
- primitive
- lpe
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:19:14+08:00'
  notes: 已对照原文核对：AppInfo 为 Desktop Bridge 应用调用 CreateAppContainerToken 未模拟用户 → SYSTEM 在用户 AppContainerNamedObjects 下建带显式 SD 的对象目录、用户可删改对象管理器符号链接重定向创建位置、NtCreateLowBoxToken 失败删除前开句柄保活（多处理器几乎必成）、原 PoC 仅到任意对象目录创建、修复为 CreateAppContainerTokenForUser（2018-06 补丁）均与原文一致；原文未给该原语完整代码，卡内流程示意已注明非原文代码；未复现
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-arbitrary-object-directory-creation-appinfo-createappcontainertoken-redirect/
draft: false
kb_aliases:
- 任意对象目录创建
- CreateAppContainerToken
- CreateAppContainerTokenForUser
- AppContainerNamedObjects
- AppInfo 服务提权
- NtCreateLowBoxToken
- 对象管理器目录重定向
- Object Directory Creation
- 任意对象目录创建原语
---

## 一句话结论

对象管理器目录独立于文件系统目录（用 `NtCreateDirectoryObject` 等系统调用创建/操作），同样存在「特权创建」与「符号链接劫持」类问题。AppInfo 服务为 Desktop Bridge 应用创建 AppContainer 令牌时调用未公开 API `CreateAppContainerToken` 而未模拟用户，使其在用户的 `AppContainerNamedObjects` 对象目录下以服务身份（SYSTEM）创建对象目录，且该目录带显式安全描述符、允许用户完全访问；由于用户可向自己的 `AppContainerNamedObjects` 目录写入任意对象，可删除/替换其中的对象管理器符号链接，把新目录的创建位置重定向到对象管理器命名空间的任意位置（如 `\GLOBAL??\KnownDlls`）。重定向后 `NtCreateLowBoxToken` 会因目录不在预期位置而失败、目录随后被删除，但只要在删除前抢先打开该目录的句柄，目录就会保持存活——由此得到「任意对象目录创建（用户完全访问）」原语。

## 原理

- **对象管理器目录**：与普通文件目录无关，用一组单独的系统调用（如 `NtCreateDirectoryObject`，而非 `NtCreateFile`）创建和操作；即使不是文件目录，也容易受到与文件系统同类的问题影响，包括特权创建和符号链接劫持攻击。
- **漏洞根因（AppInfo / CreateAppContainerToken）**：
  - AppInfo 服务负责创建新的 Desktop Bridge（Desktop Bridge 应用）应用，期间调用未记录的 API `CreateAppContainerToken` 做内部管理；
  - 该 API 会在用户的 `AppContainerNamedObjects` 对象目录下创建对象目录，用于支持操作系统重定向 `BaseNamedObjects` 与 RPC 端点；
  - 调用 API 时没有模拟用户（在 `CreateProcess` 中调用一般不是大问题），因此对象目录是用服务标识（SYSTEM）创建的；
  - 目录创建时带显式安全描述符，允许用户完全访问——这一点对后续利用很重要。
- **符号链接重定向**：用户可以在自己的 `AppContainerNamedObjects` 目录中写入任意对象，所以能删除对象管理器符号链接，并把服务即将创建的目录导向对象管理器命名空间中的任意位置。
- **竞态保活**：如果目录没有创建在 `AppContainerNamedObjects` 下（因为位置已被重定向），创建令牌并在操作过程中捕获目录句柄的底层系统调用 `NtCreateLowBoxToken` 会失败，于是目录虽然被创建出来但很快被删除。绕过方法是在删除前打开这个新建目录的句柄——打开句柄后目录保持活动；实践中只要系统有多个处理器（任何现代系统基本都是），几乎都能成功。
- **原 PoC 的终点与修复**：作者最初提交的 PoC 都只做到「创建一个任意对象目录」。修复是新增 API `CreateAppContainerTokenForUser`，在创建 AppContainer 令牌期间模拟令牌，确保所有对象只以用户权限创建；由于是新 API，旧代码若仍调用 `CreateAppContainerToken` 就仍可被利用。
- **与后续利用的关系**：本原语本身是「以 SYSTEM 身份、按攻击者指定路径、带用户完全访问 SD 创建对象目录」。把它与 DefineDosDevice 的全局符号链接创建、KnownDlls 劫持组合，才构成完整的本地提权链（见关联卡）。

## 触发条件

- 目标 Windows 存在该 AppInfo / `CreateAppContainerToken` 缺陷（2018 年 6 月补丁之前）。
- 本地普通用户可触发 AppInfo 服务创建 Desktop Bridge 应用，从而走到 `CreateAppContainerToken`。
- 用户对自己的 `AppContainerNamedObjects` 目录可写，可删除/替换其中的对象管理器符号链接。
- 多处理器（扩大「创建后、删除前」打开句柄的竞态窗口）。

## 利用步骤

1. 在用户 `AppContainerNamedObjects` 目录中处理对象管理器符号链接（删除或重定向），使 AppInfo 即将创建的目录落到对象管理器命名空间的指定路径（例如为后续利用准备的 `\GLOBAL??\KnownDlls`）。
2. 触发 AppInfo 创建 Desktop Bridge 应用 → `CreateAppContainerToken` 未模拟用户，以 SYSTEM 在重定向位置创建带用户完全访问 SD 的对象目录。
3. 在 `NtCreateLowBoxToken` 失败并删除该目录之前，循环/并发打开该目录的句柄；拿到句柄后目录保持存活。
4. 得到任意对象目录创建原语；后续可接 DefineDosDevice 全局符号链接 → KnownDlls 劫持 → 特权服务加载任意 DLL 的提权链（见关联卡）。

原文未给出该漏洞部分的完整利用代码（作者称 PoC 附在问题跟踪器中，只做到创建任意对象目录）；以上为按原文描述整理的流程。

## PoC

原文没有贴出该原语的完整源码；按原文描述整理的流程示意（非原文代码）：

```text
1. 用户 AppContainerNamedObjects 目录下：把即将被创建目录对应的对象管理器符号链接删掉/改写，指向目标位置（例如 \GLOBAL??\KnownDlls）
2. 触发 AppInfo 服务（Desktop Bridge 应用创建）→ CreateAppContainerToken（未模拟用户）
   → 以 SYSTEM 身份在重定向位置创建对象目录，SD 显式允许用户完全访问
3. 多线程/循环 NtOpenDirectoryObject，在 NtCreateLowBoxToken 失败导致目录被删除之前打开该目录句柄
4. 句柄保活 → 任意对象目录创建（用户完全访问）原语成立
```

```text
关键对象/API：
  AppInfo 服务 → CreateAppContainerToken（未模拟用户）
  用户目录：AppContainerNamedObjects（可写任意对象）
  保活要点：NtCreateLowBoxToken 在目录被重定向后失败并删除目录 → 删除前打开目录句柄
```

## 变体与关联

- 后续利用：[[code-analysis-reverse-windows-definedosdevice-basesrv-global-symlink-knowndlls-dll-hijack-system]]——用本卡原语在 `\GLOBAL??` 下建目录并布置符号链接，配合 DefineDosDevice 全局符号链接创建把任意 DLL 注入特权服务（本地提权到 SYSTEM）。
- 关联：[[code-analysis-reverse-windows-knowndlls-handle-hijack-ppl-unsigned-dll-injection]]——另一条 KnownDlls 注入 PPL 的手法（句柄劫持 + 任意零写）。
- 关联：[[code-analysis-reverse-windows-com-typelib-proxy-type-confusion-arbitrary-write]]——另一条在 PPL 进程内取得任意写/代码执行的手法。
- 变体：任何「特权服务以 SYSTEM 在用户可控对象目录下创建对象目录/对象」的缺陷都可作为任意对象目录创建原语；对象管理器目录还可被用来做符号链接劫持、BaseNamedObjects/RPC 端点重定向等。
- 边界：已打 2018 年 6 月补丁（AppInfo 改用 `CreateAppContainerTokenForUser` 模拟用户）后不成立；单处理器或竞态窗口过短时打开句柄可能失败。

## 检测与防御

- 修复：使用 `CreateAppContainerTokenForUser`（创建令牌期间模拟用户），确保对象只用用户权限创建；排查旧代码对 `CreateAppContainerToken` 的调用。
- 检测：用户 `AppContainerNamedObjects` 目录下对象管理器符号链接被替换/重定向；`\GLOBAL??`、`\KnownDlls` 等敏感位置出现异常对象目录；Desktop Bridge 应用创建与 AppInfo 服务异常行为。
- 加固：对对象管理器敏感目录使用进程信任标签/严格 DACL；限制普通用户对 AppContainerNamedObjects 的重定向能力；最小化 SYSTEM 服务在用户可控对象目录下创建对象的路径。
