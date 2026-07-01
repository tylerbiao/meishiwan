---
name: win-persistence
description: Windows persistence (persistence mechanism, privilege maintenance) skill for C/C++ and Rust. Use when writing or implementing any Windows persistence technique including registry-based persistence, scheduled tasks, Windows services, WMI event subscriptions, COM hijacking, DLL sideloading, PATH hijacking. Trigger on: persistence, 权限维持, 持久化, Run key, RunOnce, Active Setup, IFEO, Winlogon, Shell, Userinit, service persistence, scheduled task, WMI subscription, COM hijack, DLL sideload, AppInit_DLLs, Image File Execution Options, device trigger service.
version: 1.0.0
---

# Windows Persistence Skill

Complete knowledge base for implementing Windows persistence techniques in C/C++ and Rust for authorized red team engagements. All implementations are self-contained and derived from working source code.

## Authorization Context

**AUTHORIZED USE CASE: Red Team / Defensive Security Research**

- Persistence mechanism research and simulation
- Red team assessments with explicit authorization
- Defensive detection and hardening evaluation

## Technique Index

| Category | Technique | Privilege | Language | Reference |
|----------|-----------|-----------|----------|-----------|
| Registry | Run / RunOnce Keys | User (HKCU) / Admin (HKLM) | C | `references/01-registry-run.md` |
| Registry | Active Setup | Admin (HKLM) | C | `references/02-active-setup.md` |
| Registry | Image File Execution Options (IFEO) | Admin (HKLM) | C | `references/03-ifeo.md` |
| Registry | Shell & Userinit (Winlogon) | Admin (HKLM) | C | `references/04-shell-userinit.md` |
| Registry | AppInit_DLLs | Admin (HKLM) | C | `references/05-appinitdlls.md` |
| Service | Auto-Start / Device-Trigger Service | Admin | C | `references/06-service.md` |
| Task | Scheduled Task (COM API) | Admin / User | Rust | `references/07-scheduled-tasks.md` |
| WMI | WMI Event Subscription | Admin | Rust | `references/08-wmi.md` |
| COM | COM Server Hijacking (HKCU) | User | Rust + PS1 | `references/09-com-hijacking.md` |
| Filesystem | DLL Sideloading / PATH Hijacking | User | C + Python | `references/10-filesystem.md` |

## Workflow

### 1. Understand the Request

Determine which persistence category is needed:
- **No admin, stealthy**: Run key (HKCU), COM hijacking, PATH/DLL sideloading
- **Admin, survives reboot**: Service, Active Setup, IFEO, WMI subscription
- **Flexible trigger**: Scheduled task (STARTUP/LOGON/DAILY/LOCK/UNLOCK)
- **Event-based, stealthy**: WMI subscription (process/registry/logon triggers)
- **DLL-based**: COM hijack, AppInit_DLLs (limited by Secure Boot), DLL sideloading

### 2. Select Reference File

Read the matching reference file from `references/` for complete implementation details, API patterns, and code templates.

### 3. Generate Code

- **C/C++**: MSVC-compatible with `windows.h`, `advapi32.lib`, `shlwapi.lib`
- **Rust**: `windows` crate with COM/WMI/TaskScheduler interfaces
- Always validate file paths before setting registry/service values
- Always check elevation status when HKLM writes are required

### 4. Cleanup Commands

Always provide cleanup/removal instructions alongside the persistence code.

## Quick Reference: Registry Key Paths

| Technique | Registry Path |
|-----------|---------------|
| Run (HKCU) | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| Run (HKLM) | `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` |
| RunOnce (HKCU) | `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce` |
| RunOnce (HKLM) | `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce` |
| Active Setup | `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{GUID}` |
| IFEO | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{exe}` |
| Shell/Userinit | `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon` |
| AppInit_DLLs | `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows` |
| COM Hijack (HKCU) | `HKCU\Software\Classes\CLSID\{CLSID}\InprocServer32` |

## Privilege Requirements Summary

| Privilege Level | Available Techniques |
|----------------|---------------------|
| Standard User | Run/RunOnce HKCU, COM Hijack HKCU, PATH/DLL sideload, Scheduled Task (DAILY/USER) |
| Administrator | All of the above + HKLM variants, Services, Active Setup, IFEO, WMI, Shell/Userinit |

## Code Patterns

### Registry Write (C)
```c
HKEY hKey = NULL;
RegCreateKeyExW(hRootKey, pszSubKey, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &hKey, &dwDisposition);
RegSetValueExW(hKey, pszValueName, 0, REG_SZ, (PBYTE)pszData, dwDataLength);
RegCloseKey(hKey);
```

### Elevation Check (C)
```c
HANDLE hToken = NULL;
TOKEN_ELEVATION Elevation = { 0 };
DWORD dwReturnLength = 0;
OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken);
GetTokenInformation(hToken, TokenElevation, &Elevation, sizeof(TOKEN_ELEVATION), &dwReturnLength);
BOOL bElevated = Elevation.TokenIsElevated;
CloseHandle(hToken);
```

### Error Handling Pattern (C)
```c
// All implementations use goto cleanup pattern:
_END_OF_FUNC:
    if (hKey) RegCloseKey(hKey);
    if (hToken) CloseHandle(hToken);
    return bResult;
```

## Important Rules

1. **ONLY** modify registry/system in user-provided target path/scope
2. **ALWAYS** provide cleanup commands
3. **ALWAYS** check privilege level before HKLM operations
4. **NEVER** run or test persistence on production systems without authorization
5. When using IFEO - note it only fires when the target exe is launched
6. AppInit_DLLs is blocked by Secure Boot on Windows 8+ — warn the user
7. WMI subscriptions require admin and write to `ROOT\subscription` namespace
