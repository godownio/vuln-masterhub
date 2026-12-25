---
id: defense-detection-python-startup-hook-pth-sitecustomize-wheel-static-audit
title: Python 启动钩子离线静态审计：扫 site-packages 的 .pth 可执行 import 行与 sitecustomize/usercustomize，解包离线 wheel 找 .pth 及 top_level.txt 未声明的游离顶层 .py；RECORD 归属 + SHA-256 基线 + 误报/扫描失败判读
type: scenario
domain: defense
path: defense/detection
technique: python-startup-hook-pth-sitecustomize-wheel-offline-static-audit
tags:
- defense
- detection
- python
- pth
- sitecustomize
- wheel
- pypi
- supply-chain
- static-audit
- ci-cd
cve: []
severity: medium
confidence: high
status: draft
affected_versions: 某 LLM 网关库 1.107.0；某 Agent 编排框架 1.26.1、1.26.2（恶意发布版本）
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/detection/defense-detection-python-startup-hook-pth-sitecustomize-wheel-static-audit/
draft: false
kb_aliases:
- .pth 可执行行 扫描
- sitecustomize 异常文件
- wheel 游离顶层模块
- top_level.txt 未声明
- RECORD 归属核验
- distutils-precedence.pth 误报
- audit_pth_hooks.sh
- 离线 wheel 静态扫描
---

## 一句话结论

不用启动目标解释器：在宿主机或独立扫描环境用 `find`/`grep`/`unzip` 对已安装文件和离线 wheel 做四类检查即可发现启动钩子——① `site-packages` 下 `.pth` 中含以 `import ` / `import\t` 开头的可执行行；② 异常出现的 `sitecustomize.py` / `usercustomize.py`；③ 离线 `.whl` 内夹带的 `.pth` / `sitecustomize.py`；④ `.whl` 中未在 `top_level.txt` 声明的游离顶层 `.py`。命中不等于定性：合法依赖也可能用 `.pth`（如 `distutils-precedence.pth`），要用 `RECORD` 定位归属并与独立可信制品做 SHA-256 基线比对；`top_level.txt` 只是辅助信号，解包/读取失败要按「扫描不完整」处理而不是放行。

## 原理

- **为什么必须离线**：`site` 初始化早于业务代码和 `pip` 的卸载逻辑，在受感染环境运行 `python`/`pip` 就会触发钩子（见 [[ai-security-supply-chain-pypi-wheel-root-pth-startup-hook-zero-diff-audit-bypass]]），所以审计不启动目标解释器，只在宿主机/独立扫描容器里读文件。
- **四类线索的依据**：
  1. `.pth` 可执行行：`addpackage()` 对 `import ` / `import\t` 开头的行直接 `exec(line)`，普通路径行只加入 `sys.path` → `grep -nE '^import[[:blank:]]'` 即可区分；
  2. `sitecustomize.py` / `usercustomize.py`：`execsitecustomize()` 总会尝试 `import sitecustomize`（`sys.path` 任意位置均可），`usercustomize` 在 `ENABLE_USER_SITE` 为真时导入 → 出现在 `site-packages` 的这类文件是高价值信号；
  3. wheel 内 `.pth` / `sitecustomize`：安装器按 `Root-Is-Purelib` 把归档根映射到 `site-packages`，根目录的 `.pth` 会原样落盘；
  4. 游离顶层 `.py`：某次投毒把 `__init__.py` 还原为与上一正常版本字节级一致，把载荷放到根目录的顶层 `.py`（不在 `top_level.txt` 声明）→ 用 `top_level.txt` 对照顶层 `.py` 发现未声明的游离模块。
- **判读表**：

| 审计对象 | 核验依据 | 判读 |
| --- | --- | --- |
| 已安装启动文件 | 各分发包的 `*.dist-info/RECORD` | 定位声明归属；无匹配或多重声明需单独复核 |
| 文件内容 | SHA-256、独立可信制品清单 | 判断是否出现新增文件或内容变化 |
| 顶层模块 | 实际文件清单、`top_level.txt` | 后者仅作辅助信号，不能作为可信边界 |
| 归档读取失败 | 解包返回状态及扫描错误记录 | 标记为扫描不完整，不能按安全通过处理 |

- **误报与限制**：
  - `distutils-precedence.pth` 是虚拟环境内安装工具（setuptools）的正常文件（首行为 `import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; enabled and __import__('_distutils_hack').add_shim();`）；应先通过安装元数据定位来源，再与独立可信的 setuptools 制品核对，不能因为名字看起来正常就直接放行；对没有可信基线或无法确认归属的文件保留待核验状态。
  - `top_level.txt` 并非所有 wheel 都必须提供；无告警也不代表环境绝对安全。
  - 文中 bash 脚本用 `unzip -Z1` 且忽略其错误、`find` 错误未单独收集 → 不能直接作为生产环境的强制放行门禁；部署时必须把「扫描失败」与「未命中」区分开。
- **部署位置**：私有包仓库的制品入库环节；CI 构建结束后用独立扫描容器只读检查目标镜像层。

## 触发条件

- 需要排查已安装环境或离线 wheel 是否存在启动钩子（依赖投毒排查、制品入库/CI 门禁）；
- 以只读方式访问目标目录或镜像层，不启动目标解释器；
- 目标为 venv/`site-packages` 布局或含 `.whl` 制品。

## 排查步骤

1. **确定扫描对象**：目标 venv/镜像层的 `*/site-packages/*.pth`、`sitecustomize.py`/`usercustomize.py`、离线 `.whl`。
2. **跑四类检查**（脚本见 PoC）：`.pth` 可执行 import 行 → `sitecustomize`/`usercustomize` → wheel 内 `.pth`/`sitecustomize` → wheel 内未在 `top_level.txt` 声明的顶层 `.py`。
3. **逐条判读**：命中 `distutils-precedence.pth` 之类走 `RECORD` 归属 + 独立可信制品 SHA-256 核对；wheel 根目录 `.pth`、游离顶层 `.py` 进入人工复核。
4. **对照验证**：对干净 wheel 再扫一遍应无告警（实验室 `clean_scan` 输出 `[+] 静态扫描完成：未发现可执行 .pth 钩子或异常游离模块`）。
5. **记录不完整项**：解包失败/读取失败单独记录为「扫描不完整」，不能按安全通过处理。
6. **命中后**：不要启动目标环境 `python`/`pip`，转应急处置。

## PoC

```bash
#!/usr/bin/env bash
# audit_pth_hooks.sh —— 离线扫描 Python 启动钩子（不启动目标解释器）
set -euo pipefail
TARGET_DIR="${1:-.}"
FOUND=0

echo "[*] 1. 扫描 site-packages 中包含可执行 import 语句的 .pth 文件..."
while IFS= read -r pth_file; do
  if grep -nE '^import[[:blank:]]' "$pth_file" >/dev/null 2>&1; then
    echo "  [!] 可执行 .pth 钩子: $pth_file"
    grep -nE '^import[[:blank:]]' "$pth_file" | sed 's/^/      L/'
    FOUND=1
  fi
done < <(find "$TARGET_DIR" -path '*/site-packages/*.pth' -type f 2>/dev/null)

echo "[*] 2. 扫描 site-packages 中的 sitecustomize.py / usercustomize.py..."
while IFS= read -r cust_file; do
  echo "  [!] 发现自定义启动脚本: $cust_file"; FOUND=1
done < <(find "$TARGET_DIR" -path '*/site-packages/*' \( -name 'sitecustomize.py' -o -name 'usercustomize.py' \) -type f 2>/dev/null)

echo "[*] 3. 扫描离线 .whl 包中的启动钩子与越界顶层 .py 模块..."
while IFS= read -r whl; do
  entries=$(unzip -Z1 "$whl" 2>/dev/null || true)
  hooks=$(echo "$entries" | grep -E '(^|/)(sitecustomize\.py|usercustomize\.py|[^/]+\.pth)$' || true)
  if [ -n "$hooks" ]; then
    echo "  [!] Wheel 含启动钩子文件: $whl"; echo "$hooks" | sed 's/^/      - /'; FOUND=1
  fi
  top_txt=$(echo "$entries" | grep -E '^[^/]+\.dist-info/top_level\.txt$' | head -n 1 || true)
  top_py=$(echo "$entries" | grep -E '^[^/]+\.py$' || true)
  if [ -n "$top_txt" ] && [ -n "$top_py" ]; then
    declared=$(unzip -p "$whl" "$top_txt" 2>/dev/null | tr -d '\r')
    while IFS= read -r pyf; do
      mod="${pyf%.py}"
      if ! echo "$declared" | grep -Fxq "$mod"; then
        echo "  [!] Wheel 含未声明的游离顶层模块: $whl -> $pyf"; FOUND=1
      fi
    done <<< "$top_py"
  fi
done < <(find "$TARGET_DIR" -name '*.whl' -type f 2>/dev/null)

if [ "$FOUND" -eq 0 ]; then
  echo "[+] 静态扫描完成：未发现可执行 .pth 钩子或异常游离模块。"
else
  echo "[!] 检测到高危启动钩子或越界模块，请勿直接启动目标环境 python/pip，建议离线核验后重建环境。"
  exit 2
fi
```

实验室输出（节选）：

```
[*] 1. 扫描 site-packages 中包含可执行 import 语句的 .pth 文件...
  [!] 可执行 .pth 钩子: /tmp/pth_lab/venv/lib/python3.10/site-packages/distutils-precedence.pth
      L1:import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; enabled and __import__('_distutils_hack').add_shim();
[*] 3. 扫描离线 .whl 包中的启动钩子与越界顶层 .py 模块...
  [!] Wheel 含启动钩子文件: /tmp/pth_lab/dist/demo_agent-1.26.2-py3-none-any.whl
      - af_runtime_diag_sim.pth
  [!] Wheel 含未声明的游离顶层模块: /tmp/pth_lab/dist/demo_agent-1.26.2-py3-none-any.whl -> af_runtime_diag_sim.py
[!] 检测到高危启动钩子或越界模块，请勿直接启动目标环境 python/pip，建议离线核验后重建环境。
```

## 变体与关联

- [[ai-security-supply-chain-pypi-wheel-root-pth-startup-hook-zero-diff-audit-bypass]]：被检测的投毒手法
- [[ai-security-supply-chain-python-pth-addsitedir-model-disguise]]：同类 `.pth` 钩子的其他案例；ai-security/supply-chain 下另有一张 .pth 窃密后门事件卡（id 含产品名，不复写）
- [[defense-incident-response-python-dependency-poisoning-startup-hook-no-run-offline-triage-rebuild]]：命中后的应急处置
- [[defense-hardening-cicd-dependency-supply-chain-lockfile-cooldown-static-gate-oidc-isolation]]：把扫描放进制品入库与 CI 门禁
- [[cloud-cicd-ci-oidc-id-token-federation-imds-managed-identity-theft]]：钩子可能窃取的 CI 凭据面

## 检测与防御

- 将离线静态扫描放到私有包仓库的制品入库环节与 CI 镜像扫描环节（独立扫描容器只读检查）；
- 命中后结合 `RECORD` 归属、独立可信基线 SHA-256 与制品来源/构建证明复核，降低误报；
- 扫描器要把「解包/读取失败」与「未命中」区分开，失败不能当安全通过；
- 发现高危启动钩子后不要启动目标环境 `python`/`pip`，转应急处置卡。
