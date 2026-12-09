# BloatwareGuard 機能地図（FEATURE-MAP）

この文書は、曖昧なバグ報告を受けたエージェントが自力で該当機能へ辿り、再現条件と実装箇所を特定できるようにするための地図である。
記載は現行コード（`bloatware_guard.py` / `src/Program.cs` / `config.json` / `src/config.json` / 付属スクリプト）の実測に基づく。コードに存在しない機能は載せていない。現行バージョンは Python 定数 `APP_VERSION` と C# アセンブリ情報の両方で `1.61.3`。

**現行の約束（地図の前提）**
- C# 実装（`src/Program.cs`）が canonical で、self-contained な Windows サービス EXE を作る。Python 実装（`bloatware_guard.py`）は readable reference であり、非管理者 dry-run / 診断にも使う。両者は同じ `config.json` スキーマを読む。
- C# EXE は `src/app.manifest` が `requireAdministrator` を要求するため、起動自体に管理者昇格が必要。Python は非管理者でも起動できるが、HKLM・provisioned package・scheduled task など admin-only 面は失敗するか dry-run で過少報告になる。
- `Blacklist` / `Whitelist` は大小文字を区別しない部分一致。`Whitelist` が常に優先する。空・空白の候補は読み込み時に落とされる。Python は非文字列要素も drop するが、C# は非文字列要素を typed deserialization error にする。
- `scan` / `--scan` は実削除を行う。`dry-run` / `--dry-run`、設定 `DryRun=true`、`--service-dry-run` のスキャンは照合とログ出力だけで、除去・レジストリ・サービス・タスク・hosts 変更を実行しない（照合のための読み取りクエリは実行する）。
- 除去できたものは best-effort で removal ledger に記録される。`restore` は ledger を読むが、provisioned package と Win32 program は自動復元できず manual 扱いになり得る。完全な元状態復元を約束する機能ではない。
- サービス名は Python 定数 `SERVICE_NAME` / C# の sc.exe 呼び出しともに `BloatwareGuard`。

**見方**
- 「到達方法」はシェルからの起動コマンドの粒度。Python は `python bloatware_guard.py ...`、C# は `BloatwareGuard.exe ...`。
- Python CLI は argparse なので `--scan` のような dashed form だけを受け付ける。C# CLI は主要コマンドで bare form（`scan`）と dashed form（`--scan`）の両方を受け付けるが、`--service-dry-run` / `--self-test` / `--version` / `--config` は dashed form で、`service-dry-run` のような bare form はない。
- 「識別子」は `py:` が `bloatware_guard.py` の関数名・定数名、`cs:` が `src/Program.cs` のクラス名・メソッド名・定数名、`cfg:` が設定キー、最後にファイルパスまたは外部コマンドを示す。
- Python の registry 層は多くが単独関数ではなく `apply_registry_prevention()` 内の `prev.get("<key>")` 分岐。表ではこれを `py: apply_registry_prevention()` と略記する。
- C# は `RegistryGuard.ApplyAll()` が registry 層をメソッド呼び出しへ振り分ける。Python/C# で細かいクエリ方法や順序が違う箇所は、その旨を明記する。

---

## 1. 実装・起動エントリポイント

| 実装/操作 | 到達方法 | 実際の動作 | 識別子 |
|---|---|---|---|
| C# canonical EXE | `dotnet publish src/BloatwareGuard.csproj ...` で生成した `BloatwareGuard.exe` を実行 | CLI dispatch 後、one-shot scan / restore / service control / monitor loop を実行。`Environment.UserInteractive` なら console monitor、SCM 起動なら Windows Service ホスト | `cs: Program.Main()`、`cs: GuardService`、`src/Program.cs`、`src/BloatwareGuard.csproj` |
| Python reference | `python bloatware_guard.py ...` | argparse で CLI を解釈し、one-shot scan / restore / service control / monitor loop を実行 | `py: main()`、`py: run_service()`、`bloatware_guard.py` |
| C# 既定サービスモード | `BloatwareGuard.exe`（引数なし）または `BloatwareGuard.exe --service` | 対話 console なら foreground scan loop、非対話なら `UseWindowsService()` の service host。`--service` は explicit no-op で同じ経路に落ちる | `cs: Program.Main()`、`cs: GuardService.ExecuteAsync()`、`cs: ServiceConfig` |
| Python 既定サービスモード | `python bloatware_guard.py` または `python bloatware_guard.py --service` | 無限 scan loop。`--service` は明示フラグだが、最終的には no-args と同じ `run_service()` に落ちる | `py: main()`、`py: run_service()` |
| C# ビルド | README の `dotnet publish` コマンド、`deploy_verify.bat`、CI workflow | .NET 8 / win-x64 / self-contained / single-file / trimmed EXE を `src/bin/Release/net8.0-windows/win-x64/` に出す | `src/BloatwareGuard.csproj`、`.github/workflows/ci.yml`、`deploy_verify.bat` |
| Python syntax check | `python -m py_compile bloatware_guard.py` 相当 | 実行ではなく構文検証。CI では flake8 と `--self-test` も使う | `bloatware_guard.py`、`.github/workflows/ci.yml` |
| 対話検証（実削除あり） | 管理者 PowerShell で `verify_scan.ps1` | before/after snapshot を取り、Python `--scan` を実行し、Appx/provisioned/registry diff を `C:\temp` に出す | `verify_scan.ps1` |
| SYSTEM 検証（実削除あり） | `deploy_verify.bat` で build 後、SYSTEM コンテキストで `verify_scan_sys.ps1` | C# EXE `scan` を実行し、diff とログを `C:\temp` に出す | `verify_scan_sys.ps1` |

---

## 2. CLI / 利用者が触れる操作

| 操作 | Python での到達方法 | C# での到達方法 | 実際の動作と識別子 |
|---|---|---|---|
| 1回スキャン（実削除） | `python bloatware_guard.py --scan` | `BloatwareGuard.exe scan` / `--scan` | 1 scan cycle を実行。`py: run_scan()`；`cs: Program.RunOnce()` → `cs: GuardService.RunScanPublic()`。非管理者では admin-only 面が不足する旨を警告 |
| dry-run スキャン | `python bloatware_guard.py --dry-run` | `BloatwareGuard.exe dry-run` / `--dry-run` | 同じ照合経路を通り、「Would remove / Would apply」を記録するが変更しない。`py: run_scan(dry_run=True)`；`cs: GuardService.RunScan(dryRun=true)` |
| 常駐監視 | `python bloatware_guard.py` / `--service` | `BloatwareGuard.exe` / `--service` | `ScanIntervalSeconds` 間隔で scan。`ReinstallMonitor` が有効なら baseline diff による再インストール検出も行う。`py: run_service()`；`cs: GuardService.ExecuteAsync()` / `cs: GuardService.CheckReinstalls()` |
| 常駐 dry-run | `python bloatware_guard.py --service-dry-run` | `BloatwareGuard.exe --service-dry-run` | service loop に入る前に `DryRun` を true へ強制。`py: main()`；`cs: Program.Main()` |
| installed Appx 一覧 | `python bloatware_guard.py --list-installed` | `BloatwareGuard.exe list-installed` / `--list-installed` | blacklist に一致する installed AppxPackage だけを列挙。provisioned / Win32 は出ない。framework には `[FRAMEWORK]` タグ。`py: _enum_blacklisted_packages()`；`cs: Program.ListInstalled()` / `cs: AppxManager.GetBlacklistedPackages()` |
| 復元 | `python bloatware_guard.py --restore` | `BloatwareGuard.exe restore` / `--restore` | removal ledger を読み、kind ごとに復元または manual 案内。詳細は §5。`py: run_restore()`；`cs: Program.RestorePackages()` |
| サービス登録 | `python bloatware_guard.py --install` | `BloatwareGuard.exe install` / `--install` | サービス名 `BloatwareGuard` を登録。Python は NSSM wrapper、C# は SCM-native。詳細は下の注。`py: install_service()`；`cs: Program.InstallService()` |
| サービス削除 | `python bloatware_guard.py --uninstall` | `BloatwareGuard.exe uninstall` / `--uninstall` | `sc stop` → `sc delete`。さらに tool-owned の telemetry hosts block だけ除去する。registry policy・deprovision marker・startup marker は意図的に残る。`py: uninstall_service()`；`cs: Program.UninstallService()` |
| サービス状態 | `python bloatware_guard.py --status` | `BloatwareGuard.exe status` / `--status` | `sc query BloatwareGuard` を表示。`py: main()`；`cs: Program.ShowStatus()` |
| バージョン | `python bloatware_guard.py --version` | `BloatwareGuard.exe --version` / `-v` | `BloatwareGuard v1.61.3` を表示。`py: APP_VERSION`；`cs: Program.Main()` |
| 内部 self-test | `python bloatware_guard.py --self-test` | `BloatwareGuard.exe --self-test` | 管理者不要の wiring test。Python は config parity・matcher・PowerShell JSON parsing・ledger・restore guard・registry backup coverage など T1–T14。`py: run_self_test()`；`cs: Program.RunSelfTest()` |
| help | `python bloatware_guard.py --help` / `-h` | `BloatwareGuard.exe help` / `--help` / `-h` | Python は argparse 自動 help、C# は `ShowHelp()`。C# のみ bare `help` も可。`cs: Program.ShowHelp()` |
| 設定ファイル指定 | `python bloatware_guard.py --config PATH ...` | `BloatwareGuard.exe --config PATH ...` | 既定以外の JSON を読む。Python 既定はスクリプト横 `config.json`、C# 既定は EXE と同じ directory の `config.json`。`py: DEFAULT_CONFIG_PATH` / `py: load_config()`；`cs: ConfigLoader.Load()` |

**サービス登録の実装差**
- Python: `nssm.exe` を PATH またはスクリプト横から探す。無ければ登録せず、C# 版を使う案内と `schtasks /Create ... --service` の代替コマンドを表示する。`pythonw.exe` は SCM-aware ではないため直接 `sc create` しない。NSSM 経由では `%ProgramData%\BloatwareGuard\service-stdout.log` を `AppStdout` に設定する。
- C#: 1回の昇格 cmd chain で `sc stop/delete/create/description/failure` を実行し、restart-on-failure を 60s/60s/5min に設定する。

---

## 3. スキャン周期の処理経路

1 scan cycle の主経路は Python `run_scan()`、C# `GuardService.RunScan()`。両者とも counters（matched / removed / skipped / system apps skipped / failed）を最後に出す。細部の順序は実測上少し違う。

| 段階 | 実際の処理 | 識別子 |
|---|---|---|
| restore point | destructive scan の前に System Restore を有効化し `Checkpoint-Computer -Description 'BloatwareGuard pre-scan'` を試す。Windows 側の約24h throttle や失敗は non-fatal。dry-run では実行しない | `cfg: CreateRestorePoint`、`py: create_restore_point()`、`cs: Win32Guard.CreateRestorePoint()` |
| registry backup | registry 変更前に、対象 HKLM key・service key・user key を `.reg` export する。1 process につき1回。dry-run では実行しない | `cfg: BackupRegistry`、`py: backup_registry_keys()`、`cs: RegistryGuard.BackupRegistryKeys()` |
| installed Appx 照合/除去 | `Get-AppxPackage` の JSON を読み、blacklist一致・whitelist非一致・framework除外で除去。詳細は §4.1 | `cfg: RemoveAppxPackages`、`py: _enum_blacklisted_packages()` / `py: remove_appx_package()`、`cs: AppxManager.GetBlacklistedPackages()` / `cs: AppxManager.RemoveAppxPackage()` |
| provisioned Appx 照合/除去 | `Get-AppxProvisionedPackage -Online` の JSON を読み、blacklist一致・whitelist非一致を servicing image から除去。詳細は §4.2 | `cfg: RemoveProvisionedPackages`、`py: get_blacklisted_provisioned()` / `py: remove_provisioned_package()`、`cs: AppxManager.GetBlacklistedProvisionedPackagePairs()` / `cs: AppxManager.RemoveProvisionedPackage()` |
| optional capability 除去 | IE mode・Steps Recorder・WordPad・XPS Viewer・Print/Fax/Scan・Wireless Display に一致する installed capability を除去し、除去確認できた名前だけ ledger へ | `cfg: RemoveOptionalCapabilities`、`py: remove_optional_capabilities()`、`cs: AppxManager.RemoveOptionalCapabilities()` |
| Win32 program 照合/除去 | registry Uninstall key を走査し、blacklistまたは内蔵 Win32 needle に一致するものを silent uninstall。user hive は report-only。詳細は §4.3 | `cfg: RemoveWin32Programs`、`py: get_blacklisted_win32()` / `py: remove_win32_program()`、`cs: Win32Guard.GetBlacklistedPrograms()` / `cs: Win32Guard.RemoveProgram()` |
| reprovision 防止 marker | scan で見つかった family を `Deprovisioned` / `EndOfLife` marker と 25H2 `RemoveDefaultMicrosoftStorePackages` policy へ登録。removal toggle が off でも、この persistence が on なら family を独立に列挙する | `cfg: MarkDeprovisioned`、`cfg: RemoveDefaultStorePackages`、`py: mark_deprovisioned()` / `py: apply_remove_default_store_packages()`、`cs: AppxManager.MarkDeprovisioned()` / `cs: AppxManager.ApplyRemoveDefaultStorePackages()` |
| winget sweep | blacklist entry のうち winget id 形式（`Publisher.Name`）だけを `winget uninstall -e --id ... --silent --disable-interactivity` へ渡す。winget が無ければ skip | `cfg: WingetSweep`、`py: winget_sweep()`、`cs: WingetGuard.Sweep()` |
| prevention layers | registry policy、OEM/telemetry scheduled task、ETW autologger、telemetry hosts block を idempotent に再適用。**順序差**: Python は prevention → winget、C# は winget → prevention | `py: apply_prevention_layers()` / `py: apply_registry_prevention()`、`cs: GuardService.ApplyPreventionLayers()` / `cs: RegistryGuard.ApplyAll()` |
| scan summary | `Scan complete. ...` をログ出力。dry-run では `would remove` 表現になる | `py: run_scan()`、`cs: GuardService.RunScan()` |

### 常駐 monitor の追加経路

service mode では scan 後に `ReinstallMonitor` が動く。初回 scan で provisioned / installed Appx / Win32 の baseline を取り、次回以降「前回無くて今回現れたもの」を re-install とみなして即時除去する。

| channel | baseline key | 再除去に使う識別子 |
|---|---|---|
| provisioned Appx | `DisplayName`（version bump を誤検出しないため） | `py: get_blacklisted_provisioned()` → `py: remove_provisioned_package()`；`cs: AppxManager.GetBlacklistedProvisionedPackagePairs()` → `cs: AppxManager.RemoveProvisionedPackage()` |
| installed Appx | `PackageFamilyName`、除去には同時列挙した `PackageFullName` | `py: _enum_blacklisted_packages()` → `py: remove_appx_package()`；`cs: AppxManager.GetBlacklistedPackages()` |
| Win32 | `DisplayName`。user hive entry は monitor でも report-only | `py: get_blacklisted_win32()` → `py: remove_win32_program()`；`cs: Win32Guard.GetBlacklistedPrograms()` → `cs: Win32Guard.RemoveProgram()` |

---

## 4. 除去チャネルと PowerShell / 外部プロセス連携

### 4.1 installed AppxPackage

| 項目 | 内容 | 識別子 |
|---|---|---|
| 列挙 | `Get-AppxPackage`（admin では `-AllUsers`）を実行し、`PackageFamilyName` / `Name` / `InstallPath` / `IsFramework` / `PackageFullName` を JSON 化して読む。C# は blacklist regex を PowerShell `Where-Object` にも渡し、Python は取得後に `is_target_package()` で判定する | `py: _enum_blacklisted_packages()`、`py: is_target_package()`、`cs: AppxManager.GetBlacklistedPackages()`、`cs: AppxManager.RunPackageQuery()` |
| JSON shape guard | root は object 1件または array として扱う。Python は root が dict/list かを確認し、array 要素が dict でないものは explicit に skip する。C# は `JsonElement` から必要 property を読み、malformed element / property 欠損は広い parse catch 側へ落ちる（per-row の isinstance guard ではなく、先に当たった bad row 以降の一覧も捨てられ得る） | `py: _enum_blacklisted_packages()`、`py: get_blacklisted_provisioned()`、`cs: AppxManager.GetBlacklistedPackages()` |
| dedupe | `-AllUsers` は user ごとに複数行を返し得るため `PackageFullName` で dedupe。空なら family に fallback | `py: _enum_blacklisted_packages()`、`cs: AppxManager.GetBlacklistedPackages()` |
| skip 条件 | whitelist一致、framework、`PackageFullName` なしは skip。SystemApp（`InstallPath` が null/empty）は dry-run の removable count に入れない。実削除では実装差がある: Python は先に SystemApp skip、C# は `-AllUsers` removal を試し、失敗後の user-level fallback 入口で SystemApp skip と判定する | `py: run_scan()`、`cs: GuardService.RunScan()`、`cs: AppxManager.RemoveAppxPackageForUser()` |
| 除去 | `Remove-AppxPackage -Package '<PackageFullName>' -AllUsers -ErrorAction Stop` を先に試し、失敗時は current-user 版へ fallback する。PowerShell 文字列へ入れる名前は安全 charset に限定 | `py: remove_appx_package()`、`py: _safe_pkg_name()`、`cs: AppxManager.RemoveAppxPackage()`、`cs: AppxManager.RemoveAppxPackageForUser()`、`cs: AppxManager.IsPackageNameSafe()` |
| ledger | 成功時だけ `kind="appx"`、`name=DisplayName`、`family`、`full_name` を記録 | `py: record_removal()`、`cs: RemovalLedger.Record()` |

### 4.2 provisioned AppxPackage

| 項目 | 内容 | 識別子 |
|---|---|---|
| 列挙 | `Get-AppxProvisionedPackage -Online` から `DisplayName` / `PackageName` を JSON で読む。blacklist は `DisplayName` に対して判定し、除去には exact `PackageName` を使う | `py: get_blacklisted_provisioned()`、`cs: AppxManager.GetBlacklistedProvisionedPackagePairs()` |
| 除去 | `Remove-AppxProvisionedPackage -Online -PackageName '<PackageName>' -ErrorAction Stop`。adminが必要で、失敗は scan summary の system-apps-skipped 側へ寄せる | `py: remove_provisioned_package()`、`cs: AppxManager.RemoveProvisionedPackage()` |
| family 導出 | `PackageName` は `Name_version_arch_[resourceid_]_publisher` なので、右端4つの suffix を落として family を作る。malformed 時は fallback | `py: _provisioned_family()`、`cs: AppxManager.ProvisionedFamilyName()` |
| ledger | 成功時だけ `kind="provisioned"`、`name=DisplayName`、`family`、`full_name=PackageName` を記録 | `py: record_removal()`、`cs: RemovalLedger.Record()` |

### 4.3 Win32 program

| 項目 | 内容 | 識別子 |
|---|---|---|
| 列挙場所 | HKLM 64-bit `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`、HKLM 32-bit `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`、HKCU と loaded user hive の `Software\Microsoft\Windows\CurrentVersion\Uninstall` | `py: _UNINSTALL_PATH` / `py: _UNINSTALL_PATH32` / `py: _USER_UNINSTALL_PATH`、`cs: Win32Guard.UninstallPath` / `UninstallPath32` / `UserUninstallPath` |
| 照合 | `DisplayName` を blacklist だけでなく内蔵 OEM/PUA needle 列とも照合。`SystemComponent=1` は除外し、whitelist は優先 | `py: _WIN32_BLOAT_NAMES` / `py: get_blacklisted_win32()`、`cs: Win32Guard.Win32BloatNames` / `cs: Win32Guard.GetBlacklistedPrograms()` |
| user hive 安全弁 | HKCU/HKU `<sid>` はユーザーが書き込めるため、管理者/SYSTEM 権限で uninstall string を実行しない。検出だけして report-only | `py: get_blacklisted_win32()`、`cs: Win32Guard.GetBlacklistedPrograms()` |
| 除去 | vendor `QuietUninstallString` があればそれを使う。無ければ MSI uninstall string から GUID を取り `msiexec.exe /x {guid} /qn /norestart`。silent path を推定できないものは manual removal ログ | `py: remove_win32_program()` / `py: _split_command_line()` / `py: _MSI_GUID_RE`、`cs: Win32Guard.RemoveProgram()` / `cs: Win32Guard.SplitCommandLine()` / `cs: Win32Guard.MsiGuidPattern` |
| ledger | 成功時だけ `kind="win32"`、`name=DisplayName` を記録。restore 側では自動復元せず manual 案内になる | `py: record_removal()`、`cs: RemovalLedger.Record()` |

### 4.4 optional capability / winget / scheduled task / registry / その他プロセス

| channel | 実際の外部操作 | 識別子 |
|---|---|---|
| optional capability | `Get-WindowsCapability -Online` で対象を列挙 → `Remove-WindowsCapability -Online` → 再列挙し、消えたものだけ ledger。restore は `Add-WindowsCapability -Online` | `py: remove_optional_capabilities()`、`cs: AppxManager.RemoveOptionalCapabilities()` |
| winget | `winget uninstall -e --id <id> --silent --disable-interactivity --accept-source-agreements`。restore は `winget install -e --id <id> ...` | `py: winget_sweep()` / `py: run_restore()`、`cs: WingetGuard.Sweep()` / `cs: Program.RestorePackages()` |
| OEM scheduled task | `Get-ScheduledTask` を JSON で読み、OEM/ベンダー needle に一致し、protected Microsoft prefix ではない task を `schtasks /Change /TN <path> /DISABLE` | `py: disable_oem_scheduled_tasks()` / `py: MICROSOFT_SYSTEM_TASK_PREFIXES`、`cs: ScheduledTaskGuard.DisableOemTasks()` |
| Microsoft telemetry task | 内蔵 exact path list を `schtasks /Change /TN <path> /DISABLE`。pattern match ではない | `py: TELEMETRY_TASK_PATHS` / `py: disable_telemetry_tasks()`、`cs: ScheduledTaskGuard.TelemetryTaskPaths` / `cs: ScheduledTaskGuard.DisableTelemetryTasks()` |
| registry backup/hive mount | `reg.exe export`、Default profile を `reg.exe load HKLM\BloatwareGuard_DefaultProfile <NTUSER.DAT>` / `unload` | `py: backup_registry_keys()` / `py: for_each_user_hive()` / `py: _DEFAULT_HIVE_MOUNT`、`cs: RegistryGuard.BackupRegistryKeys()` / `cs: RegistryGuard.ForEachUserHive()` / `cs: RegistryGuard.DefaultHiveMount` |
| service control | `sc stop/delete/query/create/description/failure`、Python service wrapper は `nssm` | `py: install_service()` / `py: uninstall_service()`、`cs: Program.InstallService()` / `cs: Program.UninstallService()` / `cs: Program.ShowStatus()` |
| PowerShell wrapper | Python は `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command` を `subprocess.run` で実行。C# は `ProcessStartInfo` + bounded runner。双方とも console output を OS の OEM code page で decode する | `py: run_powershell()` / `py: _oem_decode()`、`cs: Proc.Capture()` / `cs: Proc.Wait()` / `cs: Proc.OemEncoding` |

---

## 5. removal ledger と restore

### 5.1 ledger の場所と形式

- 既定パス: `%ProgramData%\BloatwareGuard\Backups\removed-packages.jsonl`。
- `cfg: BackupDirectory` を設定するとその directory 直下の `removed-packages.jsonl` に変わる。
- 1行1 JSON object。共通 key は `ts` / `kind` / `name`。Appx/provisioned では `family` / `full_name` も入る。C# writer は `family` / `full_name` を空文字でも常に出し、Python writerは入力 entry にある key だけを出すため `win32` / `capability` / `winget` では無いことがある。writer は best-effort で、書けなくても scan を止めない。
- `kind` は現行コード上 `appx` / `provisioned` / `win32` / `capability` / `winget`。
- 識別子: `py: record_removal()`、`py: run_restore()`、`cs: RemovalLedger.GetPath()`、`cs: RemovalLedger.Record()`、`cs: Program.RestorePackages()`。

### 5.2 restore の kind 別経路

| kind | `restore` / `--restore` での実際の処理 | 識別子 |
|---|---|---|
| `appx` | `Get-AppxPackage -AllUsers -Name '<name>'` で staged copy を探し、`Add-AppxPackage -DisableDevelopmentMode -Register "$($p.InstallLocation)\AppxManifest.xml"` で再登録。見つからない/失敗なら Store 手動復元を案内 | `py: _reregister_appx()`、`cs: Program.RestoreStagedPackage()` |
| `provisioned` | `full_name` の先頭 `_` より前を query name として同じ staged Appx 再登録を試す。駄目なら Microsoft Store / Settings による manual reinstall 案内 | `py: run_restore()`、`cs: Program.RestorePackages()` |
| `capability` | 名前を安全 charset に限定し、`Add-WindowsCapability -Online -Name '<name>' -ErrorAction Stop`。失敗なら Settings → Optional features を案内 | `py: run_restore()`、`cs: Program.RestorePackages()` |
| `winget` | winget id 形式を検査し、winget があれば `winget install -e --id <name> --silent --disable-interactivity --accept-source-agreements --accept-package-agreements` | `py: run_restore()`、`cs: Program.RestorePackages()` / `cs: Program.WingetRestoreAvailable()` |
| `win32` / unknown | 自動復元経路はなく、vendor または Settings からの manual reinstall としてカウント | `py: run_restore()`、`cs: Program.RestorePackages()` |
| malformed line/object | JSON parse できない行は skip。Python は object ではない JSON value を warning 付きで skip し、unsafe name も manual 扱い | `py: run_restore()`、`py: _safe_pkg_name()` |

### 5.3 ledger 以外の復元材料

| 対象 | 生成物/状態 | restore コマンドとの関係 | 識別子 |
|---|---|---|---|
| registry policy | `%ProgramData%\BloatwareGuard\backup\yyyyMMdd-HHmmss-*.reg` | `--restore` は自動適用しない。必要なら管理者が `.reg` を手動 import | `py: backup_registry_keys()`、`cs: RegistryGuard.BackupRegistryKeys()` |
| startup entry | `StartupApproved\Run` / `RunOnce` の disabled marker、startup folder の `*.bgdisabled` | `--restore` は触らない。Task Manager で再有効化するか、`.bgdisabled` 拡張子を外す手動復旧が必要 | `py: disable_startup_bloat()`、`cs: RegistryGuard.DisableStartupBloat()` |
| telemetry hosts block | `%SystemRoot%\System32\drivers\etc\hosts` の `# >>> BloatwareGuard telemetry block` ～ `# <<< BloatwareGuard telemetry block` | `BlockTelemetryEndpoints=false` にした次回適用、または `uninstall` で除去される。`--restore` は触らない | `py: set_telemetry_hosts_block()`、`cs: RegistryGuard.SetTelemetryHostsBlock()` |

---

## 6. Prevention 全キーと処理の対応

`config.json` / `src/config.json` の `Prevention` object には現行ちょうど46キーがある。以下が全一覧である。`default` は同梱 JSON の値。Python の registry 層は個別関数化されていない限り `apply_registry_prevention()` 内の同名キー分岐。

| key | default | 実際の処理 | 識別子 |
|---|---:|---|---|
| `RemoveAppxPackages` | true | installed AppxPackage を照合・除去（§4.1） | `py: _enum_blacklisted_packages()` / `py: remove_appx_package()`、`cs: AppxManager.GetBlacklistedPackages()` / `cs: AppxManager.RemoveAppxPackage()` |
| `RemoveProvisionedPackages` | true | provisioned AppxPackage を照合・除去（§4.2） | `py: get_blacklisted_provisioned()` / `py: remove_provisioned_package()`、`cs: AppxManager.GetBlacklistedProvisionedPackagePairs()` / `cs: AppxManager.RemoveProvisionedPackage()` |
| `DisableConsumerExperiences` | true | Windows Consumer Features を policy で止め、Clipchamp context-menu shell extension を block list に入れる | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableConsumerExperiences()` |
| `DisableCloudContent` | true | cloud/suggested content、Spotlight、third-party suggestions、share-sheet promotion、Settings Home promo などの CloudContent/Explorer 系 surface を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableCloudContent()` |
| `PreventDeviceMetadata` | true | device metadata / companion app download を network 経路で止める policy を書く | `py: apply_registry_prevention()`、`cs: RegistryGuard.PreventDeviceMetadata()` |
| `DisableOemScheduledTasks` | true | OEM/vendor task を列挙して disable。protected Microsoft system task は skip | `py: disable_oem_scheduled_tasks()`、`cs: ScheduledTaskGuard.DisableOemTasks()` |
| `BlockProvisioning` | true | ContentDeliveryManager の silent install、SubscribedContent surface、Open-With store nag、online tips、Chat/Teams auto-install、push-to-install 等を HKLM + user hive で止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.BlockProvisioning()` |
| `ReinstallMonitor` | true | service loop で provisioned/Appx/Win32 baseline diff を検出し、再出現したものを即時再除去 | `py: run_service()`、`cs: GuardService.CheckReinstalls()` |
| `DisableCopilot` | true | Copilot policy、shell eligibility、voice agent、nudge/taskbar/systray override などを HKLM + user hive に適用 | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableCopilot()` |
| `DisableRecall` | true | Recall / Windows AI の policy と feature removal、25H2 Settings agent / Paint / Notepad AI / AI-actions override を適用 | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableRecall()` |
| `DisableSearchSuggestions` | true | Start/Search の Bing web result・search suggestion・cloud content系を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableSearchSuggestions()` |
| `DisableWidgets` | true | Widgets board policyと taskbar button を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableWidgets()` |
| `DisableTelemetry` | true | DiagTrack service、advertising ID、tailored experiences、ink/typing collection、feedback nag、activity history 等を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableTelemetry()` |
| `DisableGameDvr` | true | GameDVR / Game Bar background capture を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableGameDvr()` |
| `DisableDeliveryOptimization` | true | Delivery Optimization の P2P update sharing を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableDeliveryOptimization()` |
| `DisableOneDrive` | false | opt-in。OneDrive sync を止め Explorer pin を隠す | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableOneDrive()` |
| `DisableChatTaskbar` | true | Teams Chat taskbar button を隠す | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableChatTaskbar()` |
| `DisableEdgeBloat` | true | Edge sidebar / startup boost / prelaunch / first-run / AI surface を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableEdgeBloat()` |
| `RemoveOptionalCapabilities` | true | IE mode・Steps Recorder・WordPad・XPS Viewer・Print/Fax/Scan・Wireless Display capability を除去 | `py: remove_optional_capabilities()`、`cs: AppxManager.RemoveOptionalCapabilities()` |
| `RemoveWin32Programs` | true | Win32 OEM/PUA program を silent uninstall（§4.3） | `py: get_blacklisted_win32()` / `py: remove_win32_program()`、`cs: Win32Guard.GetBlacklistedPrograms()` / `cs: Win32Guard.RemoveProgram()` |
| `CreateRestorePoint` | true | destructive scan の前に restore point を作る（self-throttle） | `py: create_restore_point()`、`cs: Win32Guard.CreateRestorePoint()` |
| `DisableTelemetryTasks` | true | Microsoft telemetry/CEIP scheduled task exact list を disable | `py: disable_telemetry_tasks()` / `py: TELEMETRY_TASK_PATHS`、`cs: ScheduledTaskGuard.DisableTelemetryTasks()` / `cs: ScheduledTaskGuard.TelemetryTaskPaths` |
| `DisableStartupBloat` | true | Run/RunOnce entryに StartupApproved disabled marker を書く。Explorer policy-run は値を除去。startup folder item は `.bgdisabled` に rename。Active Setup stub は削除 | `py: disable_startup_bloat()` / `py: disable_active_setup_stubs()`、`cs: RegistryGuard.DisableStartupBloat()` / `cs: RegistryGuard.DisableActiveSetupStubs()` |
| `DisableErrorReporting` | true | Windows Error Reporting upload と関連 UI/logging surface を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableErrorReporting()` |
| `DisableEdgeUpdateBloat` | true | Edge update service を demand-start に落とし、Edge update task を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableEdgeUpdateBloat()` |
| `BlockOemDriverUpdates` | true | Windows Update 経由の OEM driver payload / driver co-installer 経路を制限する | `py: apply_registry_prevention()`、`cs: RegistryGuard.BlockOemDriverUpdates()` |
| `DisableAppPermissions` | true | conservative な AppPrivacy permission を force-deny。camera/mic/location は意図的に触らない | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableAppPermissions()` |
| `DisableXboxServices` | true | Xbox service を demand-start に落とす | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableXboxServices()` |
| `BackupRegistry` | true | 変更対象 registry key を `.reg` export してから適用（1 process 1回） | `py: backup_registry_keys()` / `py: _BACKUP_KEY_PATHS` / `py: _USER_BACKUP_KEY_PATHS`、`cs: RegistryGuard.BackupRegistryKeys()` / `cs: RegistryGuard.BackupKeyPaths` / `cs: RegistryGuard.UserBackupKeyPaths` |
| `DisablePrintSpooler` | false | opt-in。Print Spooler service を止め、PrintNightmare surface を減らす。印刷はできなくなる | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisablePrintSpooler()` |
| `DisableModernStandbyNetworking` | false | opt-in。Modern Standby (S0) 中の network connectivity を policy で切る | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableModernStandbyNetworking()` |
| `BlockOemWpbtExecution` | true | UEFI WPBT 経由の OEM binary injection を block する policy を書く | `py: apply_registry_prevention()`、`cs: RegistryGuard.BlockOemWpbtExecution()` |
| `DisableReservedStorage` | true | Reserved Storage を無効化し、約7GBの予約領域運用をやめる | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableReservedStorage()` |
| `DisableCloudClipboard` | true | cross-device clipboard sync / cloud clipboard upload を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableCloudClipboard()` |
| `DisableRemoteAssistance` | true | Remote Assistance の inbound offer を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableRemoteAssistance()` |
| `BlockInsiderPreview` | true | Windows Insider preview enrollment を block する | `py: apply_registry_prevention()`、`cs: RegistryGuard.BlockInsiderPreview()` |
| `DisableMiscBloatServices` | true | push/MDM、Maps、media sharing、diagnostics、Nearby Sharing、Store push-install、NFC payment、Phone Link、vendor telemetry、SysMain、search indexer 等の misc service を demand-start に落とし、RemoteRegistry を無効化 | `py: apply_registry_prevention()` / `py: demote_service()` / `py: _MISC_DEMOTE_SERVICES`、`cs: RegistryGuard.DisableMiscBloatServices()` / `cs: RegistryGuard.MiscBloatServices` |
| `DisableSpotlight` | true | Desktop Spotlight / wallpaper promo channel を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableSpotlight()` |
| `DisableAutoplay` | true | AutoPlay/AutoRun を止める | `py: apply_registry_prevention()`、`cs: RegistryGuard.DisableAutoplay()` |
| `NoForcedReboot` | true | ログオン中の forced Windows Update reboot を抑止する | `py: apply_registry_prevention()`、`cs: RegistryGuard.NoForcedReboot()` |
| `HideStartRecommendations` | true | Start menu の Recommended section / promoted-app surface を隠す | `py: apply_registry_prevention()`、`cs: RegistryGuard.HideStartRecommendations()` |
| `MarkDeprovisioned` | true | blacklist family の `Deprovisioned` と `EndOfLife` marker を HKLM に作り、feature update / Store reinstall を抑止 | `py: mark_deprovisioned()` / `py: _DEPROVISIONED_PATH` / `py: _EOL_PATH`、`cs: AppxManager.MarkDeprovisioned()` / `cs: AppxManager.DeprovisionedPath` / `cs: AppxManager.EndOfLifePath` |
| `RemoveDefaultStorePackages` | true | 25H2 `RemoveDefaultMicrosoftStorePackages` policy に family を登録し、新規 user profile の初回 sign-in で OS 側に default Store package を外させる | `py: apply_remove_default_store_packages()` / `py: _REMOVE_DEFAULT_PKGS_PATH`、`cs: AppxManager.ApplyRemoveDefaultStorePackages()` / `cs: AppxManager.RemoveDefaultPkgsPath` |
| `BlockTelemetryEndpoints` | true | pure-telemetry endpoint を hosts file の marked block で `0.0.0.0` に null-route。off にすると block を除去する | `py: set_telemetry_hosts_block()` / `py: _TELEMETRY_HOSTS`、`cs: RegistryGuard.SetTelemetryHostsBlock()` / `cs: RegistryGuard.TelemetryHosts` |
| `WingetSweep` | true | winget id 形式の blacklist entry を winget uninstall へ渡す | `py: winget_sweep()` / `py: _WINGET_ID_RE`、`cs: WingetGuard.Sweep()` / `cs: WingetGuard.WingetIdIsMatch()` |
| `DisableTelemetryAutologgers` | true | boot-time telemetry ETW AutoLogger session と diagnostic channel を止める | `py: disable_telemetry_autologgers()`、`cs: RegistryGuard.DisableTelemetryAutologgers()` / `cs: RegistryGuard.TelemetryAutologgers` |

### ユーザー hive への到達方法

per-user 設定が必要な層は、loaded interactive profile SID + Default profile template + HKCU に対して同じ値を適用する。Default profile は一時的に `HKLM\BloatwareGuard_DefaultProfile` へ mount する。SYSTEM service 実行時に実ユーザー hive へ届かない問題を避けるための経路。

- Python: `py: for_each_user_hive()`、`py: set_user_dword_all_hives()`、`py: _default_profile_dat()`、`py: _DEFAULT_HIVE_MOUNT`、`py: _USER_SID_RE`
- C#: `cs: RegistryGuard.ForEachUserHive()`、`cs: RegistryGuard.SetUserDwordAllHives()`、`cs: RegistryGuard.GetDefaultProfileDat()`、`cs: RegistryGuard.DefaultHiveMount`、`cs: RegistryGuard.UserSidPattern`

---

## 7. `config.json` の全キー

root `config.json` と `src/config.json` は現行同一内容。既定の読み込み先は、Python では `bloatware_guard.py` と同じ directory の `config.json`、C# では EXE と同じ directory の `config.json`。`--config PATH` で差し替えられる。

| key | type / 現行値 | 実際の意味 | 識別子 |
|---|---|---|---|
| `ScanIntervalSeconds` | number / `300` | service loop の scan 間隔。60未満は service 開始時に60秒へ clamp。Python は int 変換できない値を300へ fallback してから clamp、C# は typed int なので非 number は config load error。one-shot scan では使わない | `cs: GuardConfig.ScanIntervalSeconds`、`py: run_service()`、`cs: GuardService.ExecuteAsync()` |
| `LogFilePath` | string / `C:\ProgramData\BloatwareGuard\bloatware-guard.log` | file log の出力先。Python は読み込んだ config を使い、1MB・backupCount=1 の rotating file。C# は 1MB超で `<path>.old` 1世代へ renameするが、`GuardLogger` は `--config` 先ではなく EXE 横 `config.json` を独立に読む（現行の実測挙動） | `py: setup_logging()` / `py: LOG_FILE`、`cs: GuardConfig.LogFilePath` / `cs: GuardLogger.ResolveLogFilePath()` |
| `Blacklist` | string array / 236 entries | package family / DisplayName / startup名 / winget id 等に使う部分一致 needle。空・空白は両実装で除去。Pythonは非文字列要素も除去、C#は非文字列要素で config load error | `cs: GuardConfig.Blacklist`、`py: DEFAULT_BLACKLIST` / `py: is_target_package()` |
| `Whitelist` | string array / 12 entries | blacklist より優先する保護リスト。同じく部分一致。要素の sanitize 規則は `Blacklist` と同じ | `cs: GuardConfig.Whitelist`、`py: DEFAULT_WHITELIST` / `py: is_target_package()` |
| `Prevention` | object / 46 boolean keys | 各 prevention layer の on/off。全キーと処理対応は §6。型は boolean 必須 | `cs: GuardConfig.Prevention` / `cs: PreventionLayers`、`py: apply_registry_prevention()` / `py: apply_prevention_layers()` |
| `DryRun` | boolean / `false` | service mode の scan を dry-run にする。one-shot `--dry-run` や `--service-dry-run` とは別に、config でも強制できる | `cs: GuardConfig.DryRun`、`py: run_service()` / `py: run_scan()` |
| `BackupDirectory` | string / root JSON では省略 | removal ledger directory。省略時は `%ProgramData%\BloatwareGuard\Backups`。C# が生成する default config では明示される | `cs: GuardConfig.BackupDirectory`、`py: record_removal()` / `py: run_restore()`、`cs: RemovalLedger.GetPath()` |

**shape validation**
- Python `load_config()` は root object、`Blacklist`/`Whitelist` array、`Prevention` object、および `DryRun`/`Prevention.*` の boolean を検査し、wrong shape は明確な error で終了する。empty/blank・非文字列の Blacklist/Whitelist entry だけは drop して続行する。
- C# `ConfigLoader.Load()` は typed deserialization（`GuardConfig` / `PreventionLayers`）で wrong type を弾き、null/empty の blacklist/whitelist entry を除去する。
- config file が無ければ両実装とも default config を atomic write してから使う。

---

## 8. 生成・利用するファイルと状態

| ファイル/状態 | 生成・利用タイミング | 識別子 |
|---|---|---|
| `config.json` | Python の既定入力。無ければ default を生成 | `py: DEFAULT_CONFIG_PATH` / `py: load_config()` |
| `src/config.json` | C# project に `CopyToOutputDirectory=PreserveNewest` で紐付く入力。build output では EXE 横にコピーされる | `src/BloatwareGuard.csproj`、`cs: ConfigLoader.Load()` |
| `src/bin/Release/net8.0-windows/win-x64/BloatwareGuard.exe` | C# build output。repo 管理対象外の生成物 | `src/BloatwareGuard.csproj`、`deploy_verify.bat` |
| `%ProgramData%\BloatwareGuard\bloatware-guard.log` | 両実装の既定 file log | `py: LOG_FILE`、`cs: GuardLogger.ResolveLogFilePath()` |
| `%ProgramData%\BloatwareGuard\bloatware-guard.log.1` | Python rotating log の1世代前 | `py: setup_logging()` |
| `%ProgramData%\BloatwareGuard\bloatware-guard.log.old` | C# rotating log の1世代前 | `cs: GuardLogger.Write()` |
| `%ProgramData%\BloatwareGuard\service-stdout.log` | Python/NSSM service stdout。C# native service では使わない | `py: install_service()` |
| Windows Event Log `Application` / source `BloatwareGuard` | C# が console/file logと並行して書く。source 作成は admin 次第で失敗し得るが non-fatal | `cs: GuardLogger.EventSource` / `cs: GuardLogger.EnsureSourceExists()` |
| `%ProgramData%\BloatwareGuard\Backups\removed-packages.jsonl` | removal ledger。`BackupDirectory` で変更可 | `py: record_removal()`、`cs: RemovalLedger.GetPath()` |
| `%ProgramData%\BloatwareGuard\backup\yyyyMMdd-HHmmss-*.reg` | registry backup。HKLM/service/user key export。case が `Backups` と違い lowercase `backup` なのは現行コード通り | `py: backup_registry_keys()`、`cs: RegistryGuard.BackupRegistryKeys()` |
| `%SystemRoot%\System32\drivers\etc\hosts` | telemetry endpoint block の読み書き対象。marker は `# >>> BloatwareGuard telemetry block` / `# <<< BloatwareGuard telemetry block` | `py: _hosts_file_path()` / `py: _HOSTS_BLOCK_BEGIN` / `py: _HOSTS_BLOCK_END`、`cs: RegistryGuard.HostsBlockBegin` / `cs: RegistryGuard.HostsBlockEnd` |
| user/common Startup folder の `*.bgdisabled` | startup folder bloat itemを rename した状態。手動で拡張子を外せば戻せる | `py: disable_startup_bloat()`、`cs: RegistryGuard.DisableStartupBloat()` |
| Default profile `NTUSER.DAT` | 未来ユーザーへ継承させるため一時 mount して読み書き。通常 `C:\Users\Default\NTUSER.DAT` | `py: _default_profile_dat()`、`cs: RegistryGuard.GetDefaultProfileDat()` |
| SCM service `BloatwareGuard` | `install` が作成、`status` が `sc query`、`uninstall` が削除 | `py: SERVICE_NAME`、`py: install_service()` / `py: uninstall_service()`、`cs: Program.InstallService()` / `cs: Program.UninstallService()` / `cs: Program.ShowStatus()` |
| `C:\temp\before.reg` / `after.reg` / `prov_before.txt` / `prov_after.txt` / `appx_before.csv` / `appx_after.csv` | `verify_scan.ps1` が作る検証 snapshot | `verify_scan.ps1` |
| `C:\temp\verify_scan.log` / `scan_stdout.txt` / `scan_stderr.txt` / `appx_before.txt` / `appx_after.txt` | `verify_scan_sys.ps1` が作る SYSTEM 検証ログと snapshot | `verify_scan_sys.ps1` |

---

## 9. 症状から辿る索引

| 報告の切り口 | 最初に見る場所 |
|---|---|
| 「dry-runなのに変わった / 変わらない」 | CLI dispatch（`py: main()` / `cs: Program.Main()`）→ `py: run_scan(dry_run=True)` / `cs: GuardService.RunScan(dryRun=true)` → dry-run 分岐がある各層。service modeなら `cfg: DryRun` と `--service-dry-run` |
| 「Appxが消えない」 | `Blacklist`/`Whitelist`一致 → framework/SystemApp/PackageFullName skip → `Remove-AppxPackage` の exit code。`py: _enum_blacklisted_packages()`、`cs: AppxManager.GetBlacklistedPackages()`、`cs: AppxManager.RemoveAppxPackageForUser()` |
| 「再起動/更新後にAppxが戻る」 | `ReinstallMonitor` の baseline diff、`MarkDeprovisioned`、`RemoveDefaultStorePackages`、OEM scheduled task、winget sweep。`py: run_service()`、`py: mark_deprovisioned()`、`py: apply_remove_default_store_packages()` |
| 「provisionedだけ残る」 | admin権限、`Get-AppxProvisionedPackage` JSON、`PackageName` 導出。`py: get_blacklisted_provisioned()`、`cs: AppxManager.GetBlacklistedProvisionedPackagePairs()` |
| 「Win32のMcAfee/Norton/OEMアプリが残る」 | registry Uninstall key列挙、内蔵 needle、user-hive report-only、silent uninstaller有無。`py: get_blacklisted_win32()`、`cs: Win32Guard.RemoveProgram()` |
| 「restoreできない」 | まず `removed-packages.jsonl` の `kind` を見る。`appx`/`provisioned` は staged copy、`capability` は Windows capability source、`winget` は winget presence、`win32` は manual。`py: run_restore()`、`cs: Program.RestorePackages()` |
| 「サービスが登録/起動しない」 | Pythonは NSSM presenceと error 1053 回避経路、C#は SCM-native登録と UAC。`py: install_service()`、`cs: Program.InstallService()`、`sc query BloatwareGuard` |
| 「Copilot/Recall/Widgets等の個別機能が効かない」 | §6 の対応キーから C# メソッドまたは Python `apply_registry_prevention()` 分岐へ。user-scope設定なら `for_each_user_hive()` / `RegistryGuard.ForEachUserHive()` も見る |
| 「hostsに残る / 消えない」 | `# >>> BloatwareGuard telemetry block` marker、`BlockTelemetryEndpoints` の on/off、uninstall cleanup。`py: set_telemetry_hosts_block()`、`cs: RegistryGuard.SetTelemetryHostsBlock()` |
| 「起動時に復活する」 | startup Run/RunOnce marker、startup folder `.bgdisabled`、Active Setup stub、OEM scheduled task。`py: disable_startup_bloat()` / `py: disable_active_setup_stubs()` / `py: disable_oem_scheduled_tasks()` |
| 「ログが無い」 | `LogFilePath`、 `%ProgramData%\BloatwareGuard\bloatware-guard.log`、C# Event Log、Python/NSSM `service-stdout.log`。`py: setup_logging()`、`cs: GuardLogger` |
| 「configが読めない/意図通り効かない」 | `--config` の解決先、JSON shape validation、`Prevention` boolean型、empty entry、C# file log path が EXE 横 config から independent resolve される点。`py: load_config()`、`cs: ConfigLoader.Load()`、`cs: GuardLogger.ResolveLogFilePath()` |
