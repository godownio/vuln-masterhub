---
id: code-analysis-reverse-obfuscation-powershell-ml-lstm-deobfuscation-pipeline
title: PowerShell 机器学习反混淆流水线：LSTM 文件状态四分类器（Hex/Decimal/Obfuscated/Non-Obf）驱动十进制 ASCII 解码、去反引号/splatting/-f 重排规则与 Seq2Seq 清理网络循环
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: powershell-lstm-status-classifier-iterative-deobfuscation-pipeline
tags:
- powershell
- obfuscation
- deobfuscation
- lstm
- machine-learning
- malware-analysis
- python
- regex
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1416
  verified_at: '2026-12-20T09:13:29+08:00'
  notes: 已对照原文及19张图核对：流程图（01/09/19）、四类分类器（图10：Hex/Decimal/Obfuscated/Non-Obf）、LSTM 模型代码、ascii_char_reg 正则、remove_ticks/splatting/string_by_assign 三函数与 -f 五步、图8/图9 半成品的随机大小写残渣均一致。已修正一处：按原文 splatting 正则与替换代码，替换结果为不带引号的内部字符串（&('Get-Item') → Get-Item），原示例写成带引号已改。原文未给版本区间，未设 affected_versions。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-powershell-ml-lstm-deobfuscation-pipeline/
draft: false
kb_aliases:
- PowerShell 反混淆流水线
- File Status Classifier
- PowerShell 文件状态分类器
- PowerShell LSTM 反混淆
- 十进制 ASCII 解码
- 循环反混淆流水线
- De-encoder Deobfuscator Cleanup Network
---

## 一句话结论

面向多层混淆 PowerShell 样本的机器学习反混淆流水线：字符级 LSTM 文件状态分类器把输入判成 Hex Encoded / Decimal Encoded / Obfuscated / Non-Obf 四类之一；判为编码则用 `([0-9]{1,3})[, \)]+` 正则抽十进制 ASCII 码 `chr(int())` 解码，判为混淆则依次做去反引号（remove_ticks）、`&('...')` splatting 展开、`[string]` 赋值规约（string_by_assign）与 `-f` 占位重排；每次变换后把结果重新送分类器，循环到判为非混淆，最后交给 Seq2Seq 清理网络把随机大小写标识符规范成正常写法，输出可读脚本。

## 原理

- **为什么需要循环**：同一份样本可以“又混淆又编码”——先做字符串/结构混淆，再把整段脚本转成十进制（或十六进制）ASCII 码；解码出来后仍是混淆文本。单次分类、单次变换都不够，所以分类器是循环的控制点：流程为 File → File Status Classifier；`If encoded` → De-encoder，`If obf` → Deobfuscator（两者的输出都回环到分类器再判），`If non-obf` → Cleanup Network → Results。
- **File Status Classifier（4 类）**：输出类别为 Hex Encoded、Decimal Encoded、Obfuscated、Non-Obf。构建三步：1) 收集带标签样本；2) 对样本生成数字特征；3) 用选定算法训练。样本可按论文思路从文件共享服务或抓取的 GitHub 下载 PowerShell 脚本，再用 Invoke-Obfuscation 等工具批量生成混淆、编码变体与标签。手工聚合特征（`# of characters`、`# of vowels`、`Entropy`、反引号个数、`# of numbers`）无法表达字符之间的关系，因此改用字符级 LSTM：`Embedding(num_encoder_tokens, embedding_vector_length, input_length=sample_len)` → `LSTM(100)` → `Dropout(0.2)` → `Dense(len(classes), activation='sigmoid')`，loss=`categorical_crossentropy`、optimizer=`adam`、`train_test_split(test_size=0.20)`、batch_size=64。
- **De-encoder（十进制/十六进制 ASCII 解码）**：编码把每个字符换成 ASCII 码（`A`=65 十进制 / 41 十六进制），整段源码成为逗号/空格/右括号分隔的数字串（如 `36,112,97,99,107,97,...` → `$packa...`）。解码只需把文本里的 1~3 位数字全部抓出来转字符再拼接：`ascii_char_reg = r'([0-9]{1,3})[, \)]+'`；`ascii_chars = re.findall(ascii_char_reg, file_text)`；`chars = [chr(int(ac)) for ac in ascii_chars]`；`file_text = ''.join(chars)`。十六进制同理（两位 hex 一组 `chr(int(hex,16))`）。只要数字未被加密，这是无损的确定性变换。
- **Deobfuscator 规则**（针对 Invoke-Obfuscation 式字符串/命名混淆的确定性文本还原）：
  - `remove_ticks(line)`：`line[:-1].replace('`', '') + line[-1]`——删除标识符里的反引号（PowerShell 视反引号为转义/忽略符），保留行尾换行。
  - `splatting(line)`：正则 `(&\( *['"]{1}(.+)?['"]{1} *?\))` 匹配 `&("...")`/`&('...')` 这种“字符串转命令调用”，用捕获的内部字符串替换整个表达式（按该正则与替换代码，结果不带引号），如 `&('Get-Item')` → `Get-Item`。
  - `string_by_assign(line)`：正则 `(?:(\[[sS][tT][rR][iI][nN][gG]\])([\[\]A-Za-z0-9]+)[\)\,\.]+)` 把 `[string]XYZ` 规约成 `'XYZ'`。
  - `-f` 格式化重排五步：1) 找出 `-f` 或 `-F`；2) 找出所有 `-f` 之前的 `{[0-9]+}` 占位符；3) 找出 `-f` 之后的所有字符串和有效非字符串值；4) 用值替换占位符；5) 同一行多次循环（一行可能含多个 `-f` 表达式）。示例：`("{2}{1}{0}{3}" -f 'a','rtr','ai','n.com')` → `"airtran.com"`；`&("{2}{1}{0}"-f'Path','est-','T')` → `"Test-Path"`；`.("{2}{0}{1}" -f'et','-ADUser','S')` → `"Set-ADUser"`。
- **规则处理不了的残渣 → Cleanup Network**：随机大小写（`${dOmAiN}`、`"Test-Path"`、`[Parameter(MANdAtORy=...)]`）结构上已还原但可读性仍差，且没有固定规则决定“该规范成哪种写法”；这一类“不可逆函数”交给 Seq2Seq 编码器-解码器做词级翻译（`${LocALgROUp}` → `$LocalGroup`），只对分类器判为非混淆的文本执行，详见 [[code-analysis-reverse-obfuscation-powershell-seq2seq-cleanup-network-variable-name-normalization]]。
- **为什么成立 / 局限**：每一步只需粗分类“当前是哪类状态”，分类器把“该解码还是该去混淆”自动化，循环处理嵌套层；每类变换都具备局部可判定的文本模式（数字串、反引号、`&('...')`、`-f` 索引），因此能反复收敛。局限：对运行时才生成的字符串（随机密钥、远程取码、环境相关拼接）规则失效，需动态分析；分类器依赖训练分布，新混淆器或对抗样本可能误分类；输出是去混淆后的脚本文本而非可执行文件，语义仍需人工确认。

## 触发条件

- 有 PowerShell 文本样本（初始脚本或任一解码层），含以下一种或多种特征且可能多层叠加：十进制/十六进制 ASCII 数字序列、反引号标识符、`&("..." -f ...)`、`[string](...)` 规约、括号内 `+` 拼接、`-f` 乱序占位符、随机大小写；需要自动化/批量预处理后再分析。
- 有可信标签的训练语料：原始 PowerShell 脚本（GitHub、文件共享、自有样本）＋用混淆器/编码器合成的 Hex Encoded、Decimal Encoded、Obfuscated、Non-Obf 变体。
- 分析机有 Python 与 LSTM 框架（Keras/TensorFlow 或等价实现）；解码与规则去混淆是离线文本变换，不执行样本、不依赖 Windows/PowerShell 运行时。
- 样本的字符串由静态可逆变换构成；若关键层是运行时解密/远程拉取，则本流水线只能还原到那一层为止。

## 利用步骤

1. 造数据：下载/收集 PowerShell 脚本，分别做十进制编码、十六进制编码、随机大小写、反引号、字符串拼接、`-f` 重排、`&('...')` 调用、ASCII 字符码等变换，登记四类标签；按 8:2 划分训练/测试。
2. 训练 File Status Classifier：字符级 Tokenizer + Embedding → LSTM(100) → Dropout(0.2) → Dense(classes, sigmoid)；`categorical_crossentropy` + adam，batch_size=64。
3. 待分析文本 `text` 送入分类器得到状态。
4. 若为 Decimal Encoded → 用 `([0-9]{1,3})[, \)]+` 抽数字、`chr(int())` 拼接；若为 Hex Encoded → 按 hex 还原；回到步骤 3。
5. 若为 Obfuscated → 依次执行 remove_ticks、splatting、string_by_assign、`-f` 重排算法；回到步骤 3。
6. 若为 Non-Obf → 送 Cleanup Network（Seq2Seq）把随机大小写变量名/命令名规范化，输出“完全修正”脚本；不经清理网络直接输出的版本即“部分修正”（结构已还原但大小写仍乱）。
7. 人工复核输出（去混淆结果不是可执行文件，只恢复文本），再提取 IoC、命令链与行为结论。

## PoC

```python
# 1) 文件状态分类器（Keras）
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.20)
model = Sequential()
model.add(Embedding(num_encoder_tokens, embedding_vector_length, input_length=sample_len))
model.add(LSTM(100))
model.add(Dropout(0.2))
model.add(Dense(len(classes), activation='sigmoid'))
model.compile(loss='categorical_crossentropy', optimizer='adam', metrics=['accuracy'])
model.fit(X_train, y_train, validation_data=(X_test, y_test), epochs=epochs, batch_size=64)
```

```python
# 2) De-encoder：十进制 ASCII 数字序列 -> 文本
import re
ascii_char_reg = r'([0-9]{1,3})[, \)]+'
ascii_chars = re.findall(ascii_char_reg, file_text)
chars = [chr(int(ac)) for ac in ascii_chars]
file_text = ''.join(chars)
# 例：36,112,97,99,107,97,103,101,78,97,109,101,32,61,32,39,107,118,114,116,39
#  ->  $packageName = 'kvrt'
```

```python
# 3) Deobfuscator 规则
def remove_ticks(line):
    line = line[:-1].replace('`', '') + line[-1]
    return line

def splatting(line):
    splat_reg = r"""(&\( *['"]{1}(.+)?['"]{1} *?\))"""
    matches = re.findall(splat_reg, line)
    for match in matches:
        line = line.replace(match[0], match[1])
    return line

def string_by_assign(line):
    match_reg = r'(?:(\[[sS][tT][rR][iI][nN][gG]\])([\[\]A-Za-z0-9]+)[\)\,\.]+)'
    matches = re.findall(match_reg, line)
    for match in matches:
        replace_str = match[0] + match[1]
        line = line.replace(replace_str, "'" + match[1] + "'")
    return line

def reorder_f(line):
    # 1) 找 -f / -F；2) 取 -f 之前的 {数字} 占位符；3) 取 -f 之后的字符串/非字符串参数；
    # 4) 按索引用参数替换占位符；5) 同行循环处理其余 -f 表达式
    ...
```

```python
# 4) 循环流水线（伪代码）
def deobfuscate(text, max_rounds=20):
    for _ in range(max_rounds):
        status = classify(text)                 # hex / decimal / obfuscated / non-obf
        if status == 'non-obf':
            return cleanup_network(text)        # Seq2Seq 变量名规范化
        if status == 'decimal':
            text = decode_decimal_ascii(text)   # [0-9]{1,3} -> chr()
        elif status == 'hex':
            text = decode_hex_ascii(text)
        else:                                   # obfuscated
            text = remove_ticks(text)
            text = splatting(text)
            text = string_by_assign(text)
            text = reorder_f(text)
    return text
```

还原前后对照（部分修正版本；随机大小写留给清理网络）：

```powershell
# 还原前
${dO`m`AiN} = ("{2}{1}{0}{3}" -f 'a','rtr','ai','n.com')
if (&("{2}{1}{0}"-f'Path','est-','T') ${US`eR}) { ${USER`li`sT} = &("{0}{2}{3}{1}" -f'Ge','nt','t-','Conte') -Path ${u`SEr} }
.("{2}{0}{1}" -f'et','-ADUser','S') -Identity ${Us`ER} -Server ${D`OM`AIN}

# 还原后（部分修正）
${dOmAiN} = "airtran.com"
if ("Test-Path" ${USeR}) { ${USERlisT} = "Get-Content" -Path ${uSEr} }
"Set-ADUser" -Identity ${UsER} -Server ${DOMAIN}
```

## 变体与关联

- 关联：[[code-analysis-reverse-obfuscation-powershell-string-format-concat-backtick-regex-deobfuscation]]（反引号 + `-f` 重排 + 括号内拼接的 Python 正则去混淆）、[[code-analysis-reverse-obfuscation-powershell-braced-variable-format-reorder]]（`${...}` 花括号变量名 + `-f` + `-replace`）、[[code-analysis-reverse-obfuscation-powershell-envsubstr-index-reorder-deflate-reverse]]（`$Env:COMSpEc[4,15,25]` + `-f` + Deflate + 反转）、[[code-analysis-reverse-obfuscation-cmd-powershell-charcode-array-join-pshome-iex-replace]]（`[char[]](...) -join` 数字数组 + `$PSHOME` 下标拼 iex）。
- 关联：[[code-analysis-reverse-obfuscation-powershell-seq2seq-cleanup-network-variable-name-normalization]]（本流水线最后的 Cleanup Network）、[[code-analysis-reverse-obfuscation-powershell-decimal-ascii-ofs-getvariable-name-index-iex]]（Decimal Encoded 类的编码样本实例）、[[code-analysis-reverse-obfuscation-powershell-integer-array-scriptblock]]、[[code-analysis-reverse-obfuscation-powershell-encodedcommand-gzip-xor35-shellcode]]、[[code-analysis-reverse-obfuscation-powershell-bytearray-xor-iex-multistage]]。
- 变体：分类器可换 BiLSTM/Transformer/微调语言模型，或先按“含数字序列→decoder、含反引号/`-f`→deobf”规则做启发式初判；De-encoder 扩到 Base64/gzip/hex；规则层改用 PowerShell AST（`System.Management.Automation.Language.Parser`）做结构化重写；Cleanup Network 可用 `Get-Command` 命令表/关键字表做大小写不敏感匹配或编辑距离替代。
- 边界：运行时拼接/解密/远程取码的脚本无法静态还原；分类器受训练分布影响；`splatting`/`string_by_assign` 正则只覆盖单行简单形态，跨行或嵌套表达式需扩展；去混淆结果是文本，不保证可直接运行。

## 检测与防御

- 分析侧：把该流水线作为恶意 PowerShell 脚本的预处理（脚本块日志 4104、AMSI、邮件附件与下载的 `.ps1` 都可作输入），先自动还原再研判；保留每轮分类结果与中间文本以便回溯。
- 检测：4104/AMSI 内容中关注超长连续“数字+逗号”串、`-f` 占位符、`&("..." -f ...)`、`[string](...)`、大量反引号；还原后再按明文行为规则（下载、iex、反射加载、计划任务、凭据访问等）匹配。
- 防御：启用 Script Block Logging、Module Logging、Transcription 与 AMSI；Constrained Language Mode 配合 WDAC/AppLocker 限制 PowerShell 执行；对 Office/浏览器/邮件拉起的 PowerShell 子进程告警；分析时不要直接执行可疑脚本，先静态还原。
