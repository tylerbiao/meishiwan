# win-persistence Skill 分析报告

> 生成日期：2026-04-07

---

## 概览

| Skill 名称 | 目录名 | 版本 | 语言/平台 |
|-----------|--------|------|----------|
| win-persistence | `win-persistence` | 1.0.0 | C / Rust / PowerShell (Windows) |

---

## win-persistence — Windows 权限维持

### 目录结构

```
win-persistence/
├── SKILL.md                        # 技能入口描述 & 工作流 & 快速参考表
└── references/                     # 10 个技术参考文件
    ├── 01-registry-run.md          # Run / RunOnce 注册表持久化
    ├── 02-active-setup.md          # Active Setup 组件注册
    ├── 03-ifeo.md                  # 映像劫持（IFEO Debugger）
    ├── 04-shell-userinit.md        # Winlogon Shell / Userinit 追加
    ├── 05-appinitdlls.md           # AppInit_DLLs DLL 注入
    ├── 06-service.md               # 自启动 / 设备触发服务
    ├── 07-scheduled-tasks.md       # 计划任务（COM API，Rust）
    ├── 08-wmi.md                   # WMI 事件订阅（Rust）
    ├── 09-com-hijacking.md         # COM 服务器劫持（HKCU，Rust + PS1）
    └── 10-filesystem.md            # DLL 旁加载 & PATH 劫持（C + Python）
```

### 核心功能

**定位**：Windows 平台 C / Rust 进攻性权限维持完整知识库，覆盖从标准用户到 SYSTEM 的全权限等级，适用于授权红队评估与防御检测研究。

**工作流程**：

```
识别需求类型（权限 / 触发方式 / 隐蔽性）
    → 选择技术（参见技术索引）
    → 读取对应 references/ 文件
    → 生成代码
    → 提供清理命令
```

**主要技术模块**：

| 模块 | 技术 | MITRE ATT&CK | 权限 | 语言 |
|------|------|-------------|------|------|
| Registry Run / RunOnce | 将可执行路径写入 Run / RunOnce 键，用户登录时触发 | T1547.001 | HKCU（标准用户）/ HKLM（管理员） | C |
| Active Setup | 注册 HKLM StubPath 组件，每用户首次登录执行；可通过 Version 字段强制重触发 | T1547.014 | 管理员 | C |
| IFEO Debugger | 对目标 EXE 设置 Debugger 值，进程启动时先执行 Payload；可劫持无障碍工具实现预登录后门 | T1546.012 | 管理员 | C |
| Winlogon Shell / Userinit | 向 Shell / Userinit 值追加 Payload 路径，每次登录触发；必须追加而非覆盖 | T1547.004 | 管理员 | C |
| AppInit_DLLs | 将 DLL 注入所有加载 user32.dll 的 GUI 进程；现代 Windows 受 Secure Boot 限制，仅适用于遗留系统 | T1546.010 | 管理员 | C |
| Windows Service | 创建自启动或设备触发服务；支持普通自启、延迟自启、USB / 蓝牙 / 键盘等设备到达触发 | T1543.003 | 管理员 | C |
| Scheduled Task | 通过 Task Scheduler COM API 注册任务；支持 STARTUP / LOGON / LOCK / UNLOCK / DAILY 五种触发器；可隐藏于 Task Scheduler UI | T1053.005 | 管理员（DAILY 可标准用户） | Rust |
| WMI Event Subscription | 注册 `__EventFilter` + `CommandLineEventConsumer` + `__FilterToConsumerBinding` 三元组；支持启动 / 登录 / 进程 / 注册表 / 计数等触发；持久化存入 WMI Repository | T1546.003 | 管理员 | Rust |
| COM Hijacking | HKCU 优先于 HKLM 的 COM 查找顺序；无需管理员；通过 ForwardedFunctions.py 生成转发存根避免进程崩溃 | T1546.015 | 标准用户 | Rust + PS1 |
| DLL Sideloading / PATH 劫持 | 利用 DLL 搜索顺序或 PATH 目录顺序放置代理 DLL / 同名可执行文件；含 DWrite.dll 代理示例、FakePip 转发示例、ParseProcmonOutputForDllSideloading.py 自动化分析脚本 | T1574.001 / T1574.007 | 标准用户 | C + Python |

**权限等级决策树**：

```
需要什么权限？
├── 标准用户（无 admin）
│   ├── 隐蔽性优先 → COM 劫持（HKCU）
│   ├── 文件系统可写 → DLL 旁加载 / PATH 劫持
│   └── 定时触发 → 计划任务 DAILY（非管理员账户）
└── 管理员
    ├── 重启存活，无用户交互 → 服务（自启 / 延迟 / 设备触发）
    ├── 每次登录触发 → Run 键（HKLM）/ Active Setup / Winlogon
    ├── 目标进程启动触发 → IFEO / WMI process 订阅
    ├── 高隐蔽性，难检测 → WMI 事件订阅
    └── 遗留系统 → AppInit_DLLs（Secure Boot 关闭）
```

**代码规范**：

- **C**：MSVC 兼容，`windows.h` / `advapi32.lib` / `shlwapi.lib`；统一使用 `goto _END_OF_FUNC` 清理模式；HKLM 写入前强制校验提权状态
- **Rust**：`windows` crate（版本 0.58）+ COM / WMI / TaskScheduler 接口；unsafe FFI 块
- **通用模式**：
```c
// 提权检测
OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken);
GetTokenInformation(hToken, TokenElevation, &Elevation, ...);

// 注册表写入
RegCreateKeyExW(hRoot, pszSubKey, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &hKey, &dwDisposition);
RegSetValueExW(hKey, pszValueName, 0, REG_SZ, (PBYTE)pszData, dwDataLength);
RegCloseKey(hKey);
```

**工具脚本**：

| 脚本 | 功能 |
|------|------|
| `ParseProcmonOutputForDllSideloading.py` | 解析 Procmon CSV 输出，自动筛选"NAME NOT FOUND"的 DLL 加载记录，过滤出用户可写目录 |
| `ForwardedFunctions.py` | 解析目标 DLL 的导出表（`pefile`），生成 `.def` 转发文件或 Rust stub，防止宿主进程因缺失导出而崩溃 |

**每个技术参考文件统一包含**：
1. Overview（MITRE ATT&CK / 权限 / 触发方式）
2. 完整可编译代码实现
3. 使用示例
4. 清理命令（PowerShell / cmd）
5. Detection Notes（Sysmon Event ID、Autoruns、EDR 检测点）

---

## 技术横向对比

| 维度 | Run Key | Active Setup | IFEO | Winlogon | AppInit_DLLs | Service | Scheduled Task | WMI | COM Hijack | DLL Sideload/PATH |
|------|---------|-------------|------|----------|-------------|---------|---------------|-----|------------|-------------------|
| 最低权限 | 标准用户（HKCU） | 管理员 | 管理员 | 管理员 | 管理员 | 管理员 | 标准用户（DAILY） | 管理员 | 标准用户 | 标准用户 |
| 触发时机 | 用户登录 | 用户首次登录 | 目标进程启动 | 每次登录 | GUI 进程加载 | 开机 / 设备到达 | 灵活（5 种） | 灵活（6 种） | COM 类实例化 | 目标应用加载 DLL |
| 重启存活 | 是 | 是 | 是 | 是 | 是 | 是 | 是 | 是 | 是 | 是 |
| Autoruns 可见 | 是 | 是 | 是 | 是 | — | 是 | 是 | 需 `/wmi` 参数 | 部分 | 否 |
| 隐蔽等级 | 低 | 中 | 中 | 低 | 低 | 中 | 中 | 高 | 高 | 高 |
| 现代系统限制 | 无 | 无 | 无 | 无 | Secure Boot 封锁 | 无 | 无 | 无 | 无 | 依赖可写目录 |
| 语言 | C | C | C | C | C | C | Rust | Rust | Rust + PS1 | C + Python |

---

## Skill 结构规律

`win-persistence` 遵循与其他 Windows 类 Skill 相同的目录约定：

```
<skill-name>/
├── SKILL.md          # YAML frontmatter + 技术索引 + 工作流 + 快速参考
└── references/       # 每文件覆盖一个持久化子技术
```

`SKILL.md` YAML frontmatter 字段说明：

| 字段 | 值 / 说明 |
|------|----------|
| `name` | `win-persistence` |
| `description` | 触发关键词列表，决定 Skill 何时被加载 |
| `version` | `1.0.0` |
| `user-invocable` | 未设置（默认 false，不可通过 `/win-persistence` 直接调用） |

**触发关键词**（摘自 description）：persistence、权限维持、持久化、Run key、RunOnce、Active Setup、IFEO、Winlogon、Shell、Userinit、service persistence、scheduled task、WMI subscription、COM hijack、DLL sideload、AppInit_DLLs、Image File Execution Options、device trigger service
