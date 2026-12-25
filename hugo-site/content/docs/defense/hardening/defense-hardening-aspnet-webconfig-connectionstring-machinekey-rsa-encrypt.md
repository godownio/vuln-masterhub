---
id: defense-hardening-aspnet-webconfig-connectionstring-machinekey-rsa-encrypt
title: ASP.NET 配置加固：aspnet_regiis -pa 授权 RSA 密钥容器（NetFrameworkConfigurationKey）后 -pe 加密 web.config 的 connectionStrings 与 system.web/machineKey，或改 Trusted_Connection + 应用池自定义身份消除明文口令
type: scenario
domain: defense
path: defense/hardening
technique: aspnet-webconfig-protected-configuration-machinekey-rsa-encrypt
tags:
- aspnet
- dotnet
- iis
- web-config
- hardening
- encryption
- machinekey
- rsa
- defense
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1291
  verified_at: '2026-12-15T05:43:07+08:00'
  notes: 已对照原文与全部5张图片核对：aspnet_regiis -pa 授权 NetFrameworkConfigurationKey（图02）后 -pe 加密 connectionStrings（图03）或 system.web/machineKey，图04 显示 EncryptedData（tripledes-cbc + rsa-1_5），图05 为 IIS 应用池 Set Credentials，Trusted_Connection=True 备选与原文一致；防御加固卡，与攻击侧 -pdf 解密卡为互补非重复；非组件类无 affected_versions（已 clear）。
url: /docs/defense/hardening/defense-hardening-aspnet-webconfig-connectionstring-machinekey-rsa-encrypt/
draft: false
kb_aliases:
- aspnet_regiis -pe
- aspnet_regiis -pa
- RsaProtectedConfigurationProvider
- web.config 连接字符串加密
- MachineKey 加密
- NetFrameworkConfigurationKey
- Trusted_Connection 应用池标识
---

## 一句话结论

ASP.NET 站点的 `web.config` 里常明文存放数据库连接串和 `MachineKey`（后者用于加密/校验 ASP.NET Cookie 与防伪令牌，泄露即可伪造任意用户的已认证 Cookie）。生产部署前应在 Web 服务器上先 `aspnet_regiis -pa "NetFrameworkConfigurationKey" "<应用池身份>"` 给 ASP.NET 运行身份授予 RSA 密钥容器访问权，再 `aspnet_regiis -pe "connectionStrings"` / `-pe "system.web/machineKey"` 把对应配置节加密为 `RsaProtectedConfigurationProvider` 的 `<EncryptedData>`；或改用 `Trusted_Connection=True` + IIS 应用池自定义服务账户身份，从源头不在配置文件里放明文口令。

## 原理

- **受保护配置（protected configuration）**：ASP.NET 允许把 `web.config` 的指定节替换为 `<connectionStrings configProtectionProvider="RsaProtectedConfigurationProvider">` 包裹的 `<EncryptedData>` 块。Web 进程启动时按 provider 自动解密，业务代码读到的仍是明文——所以加密对程序透明，只防「文件被拷走/泄露」。
- **RSA provider 的两层密码学**：`RsaProtectedConfigurationProvider` 用 RSA 密钥容器加密：数据本身用对称算法（截屏中 `EncryptionMethod` 为 `tripledes-cbc`），对称密钥用容器内的 RSA 密钥加密（`rsa-1_5`），一并写入 `<KeyInfo><EncryptedKey>`；密钥容器默认名为 `NetFrameworkConfigurationKey`，安装 .NET Framework 时创建，私钥留存在本机容器内。
- **为什么先 `-pa` 授权**：ASP.NET 工作进程的身份（默认 `Network Service` 或自定义应用池账户）必须能打开该 RSA 密钥容器才能解密配置；`aspnet_regiis -pa "NetFrameworkConfigurationKey" "Network Service"` 给该身份添加容器 ACL（截屏回显 `Adding ACL for access to the RSA Key container... Succeeded!`）。自定义应用池服务账户运行时，换成该账户名授权。
- **加密命令**：`aspnet_regiis -pe "connectionStrings" -app "/TestWebsite"`（截屏回显 `Encrypting configuration section... Succeeded!`）；对 MachineKey 同理 `-pe "system.web/machineKey" -app "/TestWebsite"`。加密后打开 `web.config`，`connectionStrings`（示例中 `appSettings` 也一并被加密）变成 `configProtectionProvider="RsaProtectedConfigurationProvider"` 的 `<EncryptedData>`，密文包含 provider、加密算法与 `<Rsa Key container="NetFrameworkConfigurationKey">` 信息。
- **为什么 MachineKey 必须保护**：`MachineKey` 用于加密/解密和校验 ASP.NET Cookie 与防伪令牌；原文指出一旦恶意用户获得该密钥，就可以构造一个经过身份验证的 Cookie，以任意用户身份登录（同类风险还涉及 ViewState 反序列化与防伪令牌伪造）。
- **备选：连接串不放口令**：把连接串写成 `Trusted_Connection=True`（Windows 集成认证），并给 IIS 应用池配置自定义服务账户（高级设置 → Identity → Set Credentials），由该账户登录 MSSQL 查询（需在数据库侧授权）。这样即使配置泄露也没有可直接复用的数据库口令。
- **边界**：该加密只提高离线泄露门槛——攻击者拿到主机执行权限后可在本机用 `aspnet_regiis -pdf` 解密（见关联卡），因此还需配合最小权限数据库账户、禁用 `sa`/`xp_cmdshell` 等。

## 触发条件

- ASP.NET/IIS 应用的 `web.config`（或页面代码）中明文含有数据库连接字符串、`MachineKey`；页面代码里直接 `new OleDbConnection("Provider=SQLOLEDB;...User ID=sa;Password=...")` 属于同类的配置泄露风险。
- 存在配置被读取的实际途径：源码包泄露、`web.config.bak`/`web.config` 被下载（任意文件读取/路径遍历）、备份外泄等。
- 属于上线前加固动作，需要对 Web 服务器有管理员权限并能运行 `aspnet_regiis.exe`（`C:\Windows\Microsoft.NET\Framework\v4.0.30319\`）。

## 加固步骤

1. 确认站点应用池运行身份（默认 `Network Service`、`ApplicationPoolIdentity` 或自定义服务账户）。
2. 授权该身份访问 RSA 密钥容器 `NetFrameworkConfigurationKey`：`aspnet_regiis -pa "NetFrameworkConfigurationKey" "Network Service"`（自定义账户则替换为账户名）。
3. 加密连接字符串节：`aspnet_regiis -pe "connectionStrings" -app "/TestWebsite"`。
4. 加密 MachineKey：`aspnet_regiis -pe "system.web/machineKey" -app "/TestWebsite"`。
5. 打开 `web.config` 确认对应节已变为 `configProtectionProvider="RsaProtectedConfigurationProvider"` 的 `<EncryptedData>`，站点仍可正常访问数据库。
6. 备选/叠加：连接串改为 `Trusted_Connection=True`，IIS 应用池标识设为自定义服务账户（Advanced Settings → Identity → Set Credentials）并给该账户 MSSQL 权限。
7. 同步加固：禁用匿名访问并启用身份验证便于审计；IIS 禁用目录浏览；敏感目录用 `<location path="confidential">` 授权仅 Administrators。

## PoC

```bat
:: 在 C:\Windows\Microsoft.NET\Framework\v4.0.30319\ 下执行
aspnet_regiis.exe -pa "NetFrameworkConfigurationKey" "Network Service"
aspnet_regiis.exe -pe "connectionStrings" -app "/TestWebsite"
aspnet_regiis.exe -pe "system.web/machineKey" -app "/TestWebsite"
```

加密后的 web.config 结构（节选）：

```xml
<connectionStrings configProtectionProvider="RsaProtectedConfigurationProvider">
  <EncryptedData Type="http://www.w3.org/2001/04/xmlenc#Element"
                 xmlns="http://www.w3.org/2001/04/xmlenc#">
    <EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#tripledes-cbc" />
    <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
      <EncryptedKey xmlns="http://www.w3.org/2001/04/xmlenc#">
        <EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5" />
        <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
          <Rsa Key container="NetFrameworkConfigurationKey" />
        </KeyInfo>
        <CipherData><CipherValue>...</CipherValue></CipherData>
      </EncryptedKey>
    </KeyInfo>
    <CipherData><CipherValue>...</CipherValue></CipherData>
  </EncryptedData>
</connectionStrings>
```

备选（不放明文口令）：

```xml
<connectionStrings>
  <add name="DefaultConnection" connectionString="Server=localhost;Database=mydb;Trusted_Connection=True" />
</connectionStrings>
```

## 变体与关联

- 攻击侧对应：[[pentest-lateral-movement-aspnet-webconfig-encrypted-section-aspnet-regiis-decrypt]]（拿到主机权限后用 `aspnet_regiis -pdf` 在本机解密加密节还原数据库明文口令）——加密只防离线配置泄露，不防本机执行。
- 关联：[[web-dotnet-deser-viewstate-machinekey-textformattingrunproperties]]、[[web-dotnet-deser-viewstate-userkey-masterpage-bypass]]（MachineKey/ViewState 泄露后的反序列化利用）、[[pentest-exchange-cve-2020-0688-static-machinekey-viewstate-rce]]（静态 MachineKey 的后果）。
- 关联：web.config 被任意文件读取的入口见 `web/generic/file-inclusion` 下各 .NET 文件下载遍历卡片。
- 变体：使用 `DataProtectionConfigurationProvider`（DPAPI，绑定本机）加密时无需 `-pa` 授容器 ACL，但一般只能在原机器解密；多服务器场景用 RSA 容器导出/导入（`-px`/`-pi`）共享同一容器。
- 边界：MachineKey 加密后仍需保护 `web.config` 本身不被下载；不安全的下载扩展名白名单（只按扩展名给 Content-Type）也属于同篇原文的缓解建议。

## 检测与防御

- 检测：`web.config` 中 `connectionStrings`/`machineKey` 是否仍为明文；页面源码/异常信息是否泄露连接字符串；RSA 密钥容器 ACL 是否被过度授权。
- 防御：按上文启用受保护配置并只给应用池身份授权；或改用 `Trusted_Connection` + 应用池服务账户；数据库侧禁用 `sa`、使用仅执行所需存储过程的最小权限账户、禁用 `xp_cmdshell` 并开启 SQL Server 审计；禁用匿名访问、目录浏览，敏感目录用 `<location>` 限制。
