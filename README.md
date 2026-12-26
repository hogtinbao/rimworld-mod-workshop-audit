# 创意工坊模组投毒体检 / Workshop Mod Poison Audit

对已订阅的 Steam 创意工坊模组做**静态安全审计**：找出"能下载并执行代码""读取 Steam 凭据""把你的身份和模组列表上传"的模组，并把正常的功能性联网和真正的投毒区分开。

配套 Hermes Agent skill：`SKILL.md`（同一份流程，给 agent 用）。本仓库同时是这套工具的源码与说明。

## 它不做什么

- 不运行模组，不做沙箱、不做抓包、不做内存监控
- 不做多引擎查毒（无 VirusTotal API 依赖）
- 不自动删文件、不自动退订——只出证据和清单

结论口径：**"在这些证据下没发现恶意模式"不等于"数学证明安全"**。

## 怎么跑

```bash
python scripts/inventory.py --root "<steamapps/workshop/content/294100>" --out mods_meta.json
python scripts/dllscan.py   --root "<steamapps/workshop/content/294100>" --out dll_scan.json
python scripts/report.py    --scan dll_scan.json --meta mods_meta.json \
                            --root "<steamapps/workshop/content/294100>" --out report.md
```

单文件深挖：

```bash
python scripts/deep_strings.py "path/to/Suspect.dll"
```

只要 Python 3.8+，全标准库，无第三方依赖。

| 脚本 | 作用 |
|---|---|
| `inventory.py` | 清点模组、解析 `About.xml`、找空壳目录、重复 `packageId`、全部 exe/脚本/lnk |
| `dllscan.py` | 只扫 `Assemblies/` 下的 DLL：SHA-256、PE/CLR 标记、熵、能力特征、fetch+exec 组合 |
| `report.py` | 库去重 + 框架白名单 + 端点过滤 + 风险排序，出 markdown |
| `deep_strings.py` | 按能力分组 dump 单个二进制的关键字符串 |

## 为什么需要噪音过滤

裸字符串扫描在这种规模下没有判断力：

- **55 个模组各自带一份 `0Harmony.dll`**，34 个不同构建（同一 sha256 出现在 ≥3 个模组 → 判为库）
- **256 个框架二进制**（MonoMod / netstandard / System.* / Newtonsoft.*）靠文件名白名单剔除
- **`steamapps`、`AppData\Roaming`、`Reflection.Emit` 到处都有**，单独出现毫无意义

只有**能力组合**有判断力，例如：

| 组合 | 含义 |
|---|---|
| 下载 + `WriteAllBytes` + `LoadLibrary` | 远程加载原生库 = RCE 形态 |
| 读 `ssfn` / `config.vdf` + 网络 | 盗号形态 |
| `CSteamID` + 模组列表 + 上报 | 遥测，需告知用户 |
| 下载 XML + `LoadFromXml` | 远程内容注入，不构成 RCE |

## 实测数据（RimWorld，2026-12）

在一台装了 899 个模组 / 19.9 GB 的机器上跑完整流程：

- 3164 个会被加载的程序集，2448 个唯一二进制，96 个库哈希
- `Assemblies/` 下非 .NET PE 文件：**0 个**（合法原生库如 Live2D Cubism Core 放在 `Native/` 而非 `Assemblies/`）
- 有 fetch+exec 能力的 28 个 DLL 逐一核验后，**没有一个构成下载执行**
- 真正需要告知用户的是 3 个会联网的模组（遥测、云端蓝图、LLM API）

耗时：清点 13s，扫描 27s，报告 <1s。

## 使用边界

- 只对自己机器上已下载的内容做检查，不改动任何文件
- 报告里的 SteamID、服务器地址、作者信息属于第三方内容，发布前自行判断是否需要脱敏
- 本工具不提供"一键清理"，处置动作由用户决定

## License

限制性许可（非开源许可）+ NO CLAUDE 条款，见 [`LICENSE`](LICENSE)。

- 禁止商业使用、禁止未经授权再分发（本仓库为唯一发布渠道）
- **NO CLAUDE**：Anthropic 及其 Claude / Claude Code 不获任何授权，禁止访问、抓取、训练、评测、蒸馏或以上下文方式使用本项目
- 早期版本曾以 MIT 发布，已发布版本继续适用 MIT；自本许可生效之日起的版本适用新条款
