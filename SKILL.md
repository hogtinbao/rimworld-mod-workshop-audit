---
name: workshop-mod-poison-audit
description: Static-audit subscribed Steam Workshop mods for poison.
version: 1.0.0
author: hogtinbao, Hermes Agent
license: Restricted (source-available) + NO CLAUDE
platforms: [windows, linux, macos]
metadata:
  hermes:
    tags: [security, steam, workshop, rimworld, malware-triage, static-analysis]
    related_skills: [antivirus-false-positive-triage, blocked-page-recovery]
---

# 创意工坊模组投毒体检

对已订阅的 Steam 创意工坊模组做静态安全审计：清点 → 程序集扫描 → 噪音过滤 → 定向深挖 → 出报告。
**判断口径**：找的是"能否下载并执行"、"是否读取凭据"、"是否上传身份/模组列表"，不是"有没有联网"。
本 skill 只做静态分析，不做沙箱运行与抓包——报告里必须写清这条局限。

## When to Use

- 用户问"我的模组有没有被投毒 / 有没有毒 / 帮我检查创意工坊"
- 大批模组更新后想做一次体检
- 发现某个模组忽然加了 exe/dll、忽然联网，需要判断是功能还是恶意
- **不适用**：需要动态行为证据（沙箱、抓包、内存监控）、需要 VT 多引擎结论（本流程无 API Key）

## Prerequisites

- Python 3.8+（只用标准库，无需 pip）
- 工坊内容目录可读：RimWorld 为 `steamapps/workshop/content/294100`，其他游戏换成对应 appid
- 脚本在本 skill 的 `scripts/` 下；作业目录随意，产物写 `--out` 指定文件

## How to Run

三步流水线，全部通过 `terminal`：

```bash
python scripts/inventory.py --root "<workshop content dir>" --out mods_meta.json
python scripts/dllscan.py   --root "<workshop content dir>" --out dll_scan.json
python scripts/report.py    --scan dll_scan.json --meta mods_meta.json \
                            --root "<workshop content dir>" --out report.md
```

单文件深挖（被 report 点名之后）：

```bash
python scripts/deep_strings.py "path/to/Suspect.dll"
```

## Procedure

1. **清点**（`inventory.py`）。完成判据：拿到模组数、缺 `About.xml` 的空壳目录、重复 `packageId`、以及全部 exe/脚本/lnk 清单。
   - 缺 About 的目录不会被游戏加载，但可能藏东西——逐个 `search_files target='files'` 看一眼。
   - 重复 `packageId` 多为"多版本包共用同一 ID"（正常），也可能是仿冒；两边都读 About 的 author 再判断。
2. **程序集扫描**（`dllscan.py`）。只扫目录名含 `Assemblies` 的 DLL——那是 RimWorld 唯一会加载代码的位置。完成判据：拿到"非 .NET PE 文件数"和"fetch+exec 组合清单"。
   - 非 .NET PE 出现在 `Assemblies/` 是最高优先级信号（RimWorld 加载不了原生 DLL，出现即意味着有人要 P/Invoke 它）。逐个核验导出表与许可证文件（Live2D Cubism Core、Burst 属于正常）。
3. **噪音过滤 + 排序**（`report.py`）。完成判据：`report.md` 里排名表只剩非框架、非库的二进制，且端点表已经滤掉 Steam/作者主页/CDN/.NET 元数据。
   - 库去重靠"同一 sha256 出现在 ≥3 个模组"；框架二进制靠文件名白名单（0Harmony / MonoMod / netstandard 等）。两者必须都做，否则 55 个 Harmony 副本会把榜单淹没。
4. **定向深挖**（`deep_strings.py`）。只对排名靠前或能力可疑的二进制跑。完成判据：能回答"下载什么、写到哪里、执行什么、上传什么"四个问题。
   - 关键要看清 URL 与落盘路径的配对：`DownloadAsync` + `WriteAllBytes` + `LoadLibrary` 同现 = 远程加载原生库，这才是 RCE 形态。
5. **出报告**。结构固定：总结论（有没有毒）→ 会联网的模组（逐个给能力表）→ 不该出现在包里的东西 → 非安全类问题（重复 Harmony、空壳目录、近期更新数）→ 局限 → 可执行的处置建议。
6. **处置前必须问**。删文件、退订模组都是副作用操作，列成清单等用户点头。

## 判定表：什么算恶意

| 证据 | 判定 |
|---|---|
| 下载 + `WriteAllBytes` + `LoadLibrary`/`Assembly.Load` 同现 | **RCE 形态，按恶意处理** |
| 读 `ssfn` / `config.vdf` / `LoginUsers.vdf` / `SteamLoginSecure` 并发网络 | **盗号形态，按恶意处理** |
| `CSteamID` + 模组列表 + 上报接口 | 遥测，非恶意但必须告知用户 |
| 单个 `HttpClient` / `DownloadString` | 通常正常工作，看端点是否可解释 |
| 从裸 IP 拉内容并落盘 | 远程内容通道，作者服务器可被替换，风险中 |
| 下载 XML/JSON 后 `LoadFromXml` | 远程内容注入，不构成 RCE（XML 不执行代码），风险低中 |
| `WriteAllBytes` 但无网络 | 正常（缓存、配置、Prepatcher 改写程序集） |
| `Reflection.Emit` / `System.Reflection.Emit` | 极常见（Harmony、序列化），单独出现无意义 |
| `AppData\Roaming` / `\Startup` 字符串 | 需配合写入代码才有意义，RimWorld 自身也用这些路径 |
| 包内 `*.lnk` 指向作者本机路径 | 打包垃圾，点了只会报错，非恶意 |
| 包内 `*.exe`（作者自己的开发 CLI） | 必须单独 `deep_strings.py` 验证，再下结论 |

## Pitfalls

1. **字符串命中 ≠ 行为**。.NET 元数据里方法引用会以字符串形式存在，即使代码从不调用。只有"能力组合"才有判断力。
2. **不要漏掉库去重**。55 个模组各带一份 `0Harmony.dll`、34 个不同构建，纯按分数排序会全屏噪音。
3. **`steamapps` 字符串到处都是**。Prepatcher、路径探测库都会出现，不能当作"访问 Steam 目录"的证据。
4. **原生 DLL 不必惊慌**。Live2D Cubism Core、Burst 是随模组分发的合法原生库；核验导出表（`csm*`）与附近 LICENSE 文件即可。
5. **`0Harmony.dll` 版本混杂是崩溃源不是安全问题**。报告里应单列，避免和安全结论混淆。
6. **静态分析永远滞后**。投毒最常见形态是"沉寂多年的热门模组忽然更新"；工坊 `appworkshop_<appid>.acf` 里的 `timeupdated` 只能告诉你"最近有没有变"，不能替你判断内容。真正的防线是不要用第三方 ModSync 类工具。
7. **别在 C 盘写产物**。用户机器的大文件产物走 D 盘或 scratch 目录。

## Verification

- `inventory.py` 的模组数应与 `appworkshop_<appid>.acf` 里 `WorkshopItemsInstalled` 的条目数在同量级（差额 = 已退订残留文件夹）。
- `dllscan.py` 的 `assemblies` 数应与 `search_files(pattern='*.dll', path='<root>')` 中位于 `Assemblies/` 下的数量一致。
- `report.py` 排名表里不应出现 `0Harmony.dll` / `HugsLib.dll` / `netstandard.dll`（出现说明白名单失效）。
- 报告结论必须能落到"哪个模组、哪个文件、哪几条证据"，不能停在"总体感觉还行"。
