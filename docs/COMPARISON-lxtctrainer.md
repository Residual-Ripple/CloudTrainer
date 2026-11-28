# 与 LtsTrainer（`lxtctrainer/` / `ltstrainer/`）的对比与取舍

> **2026-11-28 更新**：目录换成了 `ltstrainer/`，内容是本项目的**新快照**。
> 最重要的变化不是加功能，而是**方向回退**：它把上一版的双目标引擎删掉了，退回单目标（只做联想），
> 转而解决「和 JiYuTrainer 同时运行」以及构建/编码/文档的卫生问题。
> 下面第 1 节保留 11-14 快照的功能矩阵作为历史记录，第 6 节记录这次的新结论和已落地项。

两个项目同源不同路：都从 JiYuTrainer 的思路出发，但 CloudTrainer 是单文件、原生 Win32、
自实现反射注入；LtsTrainer 保留了上游的多工程结构（Sciter UI + 注入 DLL），并把它扩成了双目标。

LtsTrainer 领先的地方主要在**目标数量**和**网络限制的事后清理**；CloudTrainer 领先的地方在
**注入方式、窗口接管深度和命令闸门**。下面只记事实，不做优劣评价。

## 功能对照

| 项 | CloudTrainer 1.5 | LtsTrainer |
|---|---|---|
| 目标 | 联想（单目标） | 联想 + 极域（`TargetProfile` 表驱动） |
| 界面 | 原生 GDI+ 自绘，单卡片 | Sciter HTML，双卡片 |
| 分发 | 单 exe（载荷内嵌、CRC 校验） | exe + 运行时释放 Hooks DLL |
| 注入 | 自实现反射加载，不落盘 | 写 DLL + `CreateRemoteThread` |
| Hook | IAT hook（CreateProcess/TerminateProcess/CreateFile/DeviceIoControl） | inline hook（mhook）+ IAT |
| 广播窗口 | 类名锚定 + 流水线兜底；外部持续纠正 + 子类化 | 类名 / GBK 标题匹配；外部纠正 |
| 黑屏 | 结束进程；**失败则隐藏窗口**（本次新增） | 结束进程 + 隐藏窗口 |
| 键鼠解锁 | 结束进程 + 外部投递 + 进程内 `UnhookWindowsHookEx` | 注入模块内解锁 |
| 网络限制 | 设备打开/IOCTL 拦截 + 结束执行器 + **主动删 WFP + 停服务**（本次新增） | 每 10 秒删 WFP + 停服务 |
| 命令闸门 | 有（本机裁决、目录级放行、拒绝名单） | 无 |
| 防清场 | DACL 拒绝结束 + 注入拦截 | 依赖管理员权限 |
| 进程管理 | **托盘：结束 / 重启 / 指定位置** + 同名 CLI（本次新增） | 卡片按钮：结束 / 重启 / 指定位置 |
| 配置 | 单份 ini | 每个目标一个 ini 段 |
| 防监控 | 不做（合规边界） | 有，但联想侧未验证 |
| 自更新 | 不做 | 已移除 |

## 这次吸收了什么

### 1. 主动清理已下发的 WFP 过滤器（`src/main/NetClean.cpp`）

设备层只能挡住**新的**下发；如果过滤器在工具启动前就已装进内核，拦是拦不住的。
LtsTrainer 的做法是遍历 provider / sublayer / filter 后删除。这里重写并收紧了匹配：

- 动态加载 `fwpuclnt.dll`，不新增链接依赖；
- 只按厂商特征名匹配（`inspect` / `neicloud` / `lenovo` / `wfp-traffic` / `mmclimit` / `mmc_` / `网络限制`）；
- **显式跳过** `mpssvc` / `BFE` / `WdNisSvc` 等系统 provider —— 那边的过滤器一条都不能删；
- 同时提供 dry-run，`--netprobe` 只统计不删；
- 默认 10 秒一次，日志里只有删除数大于 0 时才写一条。

### 2. 进程管理（托盘 + 命令行）

对应 LtsTrainer 卡片上的三个按钮，CloudTrainer 放在托盘里（破坏性操作加一次确认）：

| 入口 | 行为 |
|---|---|
| 托盘「结束学生端」 / `--killst` | 结束 `Student.exe` 及渲染 / 黑屏 / 键盘锁进程 |
| 托盘「重启学生端」 / `--restartst` | 结束后再从安装目录拉起 |
| 托盘「指定学生端位置…」 / `--locate <dir>` | 选目录并写入 `installDir` |

### 3. 黑屏兜底

杀不掉（权限不足 / 被看护反复拉起）时不再只记一条失败日志，而是把该进程的窗口去掉置顶、
移到屏幕外并隐藏。这是 LtsTrainer 的做法，成本很低，收益是“至少别挡着屏幕”。

### 4. 诊断

`--netprobe` 增加「厂商 WFP 过滤器：N 条」，清理策略是否命中一眼可见。

## 没照搬的部分

| 项 | 原因 |
|---|---|
| **双目标引擎** | 极域的键鼠锁在 `StudentMain.exe` 内部，CloudTrainer 没有对应的解锁路径。硬接的结果是卡片显示“已接管”但键鼠解不开，比不做更糟。见下面的分阶段计划。 |
| 防监控（假桌面 / GDI 钩子） | 与项目既定的合规定位冲突（README 明确“不做反监视”），且 LtsTrainer 自己也标注联想侧未实测。 |
| Sciter UI | 需要一个 5 MB 的 `sciter.dll`，与“单文件、无运行库依赖”冲突；现有 GDI+ 自绘已经能做出同样的视觉。 |
| 每目标独立 ini 段 | 单目标时没有收益；等双目标落地再一起改，避免半套配置。 |
| 自动守护学生端 | 结束/重启只做手动动作。持续守护会跟厂商看护进程对拉，CPU 和稳定性都不划算。 |

## 双目标移植计划（如果要做）

| 阶段 | 内容 | 风险 |
|---|---|---|
| 1 | `TargetProfile` 表 + `App` 双运行时（联想先跑通，极域只做探测） | 改动面大，但都是机械重构 |
| 2 | 极域侧的窗口/黑屏/键鼠解锁（参考 `JiYuTrainer/JiYuTrainerHooks` 的既有实现） | 需要实机验证；没有极域环境时只能照抄上游，成功率不可控 |
| 3 | 双卡界面（`design/variant-b.html` 已定稿） | 自绘层要拆成 `PaintCard` × 2 + 共享底栏 |

第 2 步是硬门槛：没有极域的实测环境，不建议先动 UI，否则做出来的是“两张卡片、一张不管用”。

## 结论

- 单目标场景下，CloudTrainer 现在的能力已经不低于 LtsTrainer（网络、窗口、命令闸门都更细）。
- 真正的差距只剩“同时管两个目标”，它卡在极域的注入解锁上，不是 UI 问题。
- 本次把不依赖极域的三块（WFP 清理、进程管理、黑屏兜底）补齐，剩下的按上表分阶段推进。

---

## 6. 11-28 快照：方向回退与工程化

### 6.1 它改了什么

| 提交 | 内容 |
|---|---|
| `400c147` 兼容与原项目同时运行 | 单实例互斥量 `JYTMutex` → `LtsTrainerMutex`；默认热键改到不冲突的组合；README 明确「可与 JiYuTrainer 同时运行，分别控制联想和极域」 |
| `888e76e` 轻度重构 | 常量集中为 `LTS_*`；函数加 `Lts` 前缀、加 `[Lenovo]` 分区注释；补全被吞掉的换行/typedef；`code-wiki/` 改名 `docs/`；vendor `sciter.lib` 让干净克隆可编译 |
| 目录整理 | 删除双目标相关的 `TargetProfile.h` / `TrainerEngine.*` / `TrainerWorker.h` 的双目标部分；`.sln` 摘掉驱动工程 |

也就是说：**它自己也放弃了「一个进程管两个目标」**，改成「两个进程各管一个 + 互不打架」。
这和我们在 `docs/COMPARISON-lxtctrainer.md` 第 5 节的结论一致 —— 极域侧的注入解锁是硬门槛，
不该为了双卡界面去硬接。

### 6.2 这次吸收了什么（1.5.1）

| 项 | 落点 | 说明 |
|---|---|---|
| 辅助进程模糊匹配 | `Core.cpp` `EnumPidsByNameFuzzy` + `Guards.cpp` | 用 `blacksl` / `pdelkey` 子串，而不是精确文件名；厂商改版加后缀（`BlackSlient_x64.exe`）时不再整类漏掉 |
| 静默启动 | `--hidden` / `-hidden` | 只留托盘，不创建状态窗；需要时从托盘或热键唤出 |
| 优雅退出 | `--quit` | 给脚本/安装器用，不用去任务管理器硬杀（本程序默认拒绝外部结束） |
| 排障报告 | `--bugreport` | 一次生成 系统/权限/安装目录/进程/模块/WFP 计数/配置/日志尾部，直接发给开发者 |
| 并存可见性 | `--probe` 增加「同类工具」一行 | 检测 `JiYuTrainer.exe` / `LtsTrainer.exe` 是否在跑，明确「极域交给它、联想交给本工具」 |
| **WFP 匹配收紧**（自查修正） | `NetClean.cpp` | 上一版把 `lenovo` 当强特征，会误删 Lenovo Vantage 等系统工具的过滤器；改为「`lenovo` + classroom/teaching/nei/课堂/教学」才算命中 |

### 6.3 仍然不做的

- **双目标引擎**：对方已回退，理由同上（极域解锁需要上游那套 HookLib/LibTDMaster 逆向）。
- **Sciter UI**：为了一个配置文件引入 5 MB 的 `sciter.dll`，和单文件分发冲突。
- **防监控**：与项目「不做反监视」的边界冲突。
- **更新器 / 内核驱动**：对方也默认不构建、不启用。

### 6.4 并存怎么用

两个工具可以同时跑，各管一个产品：

| 场景 | 组合 |
|---|---|
| 只有联想 | CloudTrainer 单开 |
| 只有极域 | JiYuTrainer 单开 |
| 两套都装了 | CloudTrainer（联想）+ JiYuTrainer（极域）同时运行 |

不会互相干扰的原因：实例名（`Local\CloudTrainer.Instance`）、窗口类（`CtStatusWnd` / `CtMsgWnd`）、
热键（`Ctrl+Alt+F/H/D`）都是独立的；CloudTrainer 的 DACL 保护反而会给同类工具加一层「禁止结束」，
教师端的批量清场杀不掉它们。
