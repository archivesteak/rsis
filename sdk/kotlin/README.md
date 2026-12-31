# RSIS Kotlin SDK (Raw Kotlin + Compose Packaging + Gradle Plugin)

This directory provides two modules implementing the `rsis-sdk/v1` protocol:

- **`:rsis-kotlin`** (`io.github.archivesteak:rsis-kotlin`, package `dev.rsis.sdk`): Pure, zero-external-runtime-dependency Kotlin library (includes an internal RFC 8259 `JsonCodec`). Compiles identically via Gradle **or** standalone `kotlinc` into a single `rsis-kotlin.jar`.
- **`:rsis-gradle-plugin`** (`io.github.archivesteak:rsis-gradle-plugin`, plugin ID `io.github.archivesteak.rsis`): Gradle Kotlin DSL plugin wrapping `:rsis-kotlin` and registering `buildRsisInstaller`, `validateRsisInstaller`, and `dumpRsisIr`.

## 1. Standalone `kotlinc` Build (Zero Gradle)

```powershell
kotlinc (Get-ChildItem -Recurse rsis-kotlin/src/main/kotlin -Filter *.kt).FullName -d rsis-kotlin.jar
kotlinc Main.kt -cp rsis-kotlin.jar -d app.jar
java -cp "rsis-kotlin.jar;app.jar" MainKt
```

## 2. Raw Kotlin DSL (Classic Native Win32 MUI2 Default)

Out of the box, RSIS builds classic native Win32 MUI2 installers matching NSIS visuals:

```kotlin
import dev.rsis.sdk.*
import java.nio.file.Paths

val installer = rsisInstaller("MyApp") {
    id = "com.example.myapp"
    version = "1.0.0"
    publisher = "Acme Corp"
    arch = TargetArch.X64
    installDir = "\$LOCALAPPDATA\\MyApp"
    autoUninstall = true
    variable("CHANNEL", "stable")
    langString("INSTALLING", 1033, "Installing MyApp...")
    compression { codec = CompressionCodec.ZSTD; level = 6 }
    pe { requestExecutionLevel = ExecutionLevel.USER; dpiAware = DpiAware.PER_MONITOR }
    upgrade { mode = UpgradeMode.REINSTALL; closeProcesses("MyApp.exe") }
    arp { registryRoot = RegRoot.HKCU; noModify = true; noRepair = true }
    ui {
        theme = UiTheme.MUI2
        welcome { title = "Welcome to MyApp" }
        page(PageKind.WELCOME)
        page(PageKind.DIRECTORY)
        page(PageKind.INST_FILES)
        page(PageKind.FINISH)
        finish { title = "Complete" }
    }
    section("Core") {
        readOnly = true
        file("dist/MyApp.exe", "\$INSTDIR\\MyApp.exe")
        run {
            ui.detailPrint(langStr("INSTALLING"))
            ifExpr(!os.isAdmin()) {
                ui.detailPrint("Per-user install")
            }
            ini.write("\$INSTDIR\\config.ini", "Setup", "Channel", variable("CHANNEL"))
        }
    }
}

val report = RsisCli.build(installer, RsisBuildOptions(out = Paths.get("dist/MyApp-setup.exe")))
```

### Opt-In Modern Theme & Direct2D Canvas

For custom installer screens that opt out of classic Win32 defaults, you can explicitly enable Dark mode, Mica backdrop, rounded corners, and a Direct2D `canvas(...)`:

```kotlin
val customUiInstaller = rsisInstaller("MyApp") {
    id = "com.example.myapp"
    version = "1.0.0"
    installDir = "\$LOCALAPPDATA\\MyApp"
    autoUninstall = true
    variable("WORKSPACE", "")
    pe { requestExecutionLevel = ExecutionLevel.USER }
    ui {
        theme = UiTheme.MUI2
        colorScheme = UiColorScheme.DARK
        backdrop = UiBackdrop.MICA
        cornerPreference = UiCornerPreference.ROUND
        screen(fullWindow = true) {
            column(padding = Edges.all(12), gap = 10) {
                canvas("hero", height = 64)
                row(gap = 10, flex = 1) {
                    card(flex = 1, padding = Edges.all(10), borderRadius = 10) {
                        label("title", "Workspace", bold = true, height = 12)
                        textInput("ws", bindVar = "WORKSPACE", placeholder = "Default")
                    }
                }
            }
            onShow {
                ui.canvas("hero") {
                    clear(0x000000, 0.0)
                    fillGradient(0, 0, 0, 0, 0x1e3a8a, 0x6d28d9, 20, 12)
                    flush()
                }
            }
        }
        page(PageKind.INST_FILES)
    }
    section("Core") {
        inlineFile("hello", "\$INSTDIR\\hello.txt")
    }
}
```

## 3. Raw Kotlin / Compose Multiplatform Packaging Registry

Matches Compose Multiplatform `WindowsPlatformSettings` semantics: `menu = true` creates a Start Menu shortcut and `shortcut = true` (or `desktopShortcut = true`) creates a Desktop shortcut.

```kotlin
import dev.rsis.sdk.packaging.*
import java.nio.file.Paths

if (RsisTargetFormat.isCompatibleWith()) {
    val report = RsisPackager.packageDistribution(
        RsisAppDistribution(
            appName = "MyComposeApp",
            packageVersion = "1.0.0",
            vendor = "Acme Corp",
            description = "Desktop application",
            appImageDir = Paths.get("build/compose/binaries/main/app/MyComposeApp"),
            mainExecutable = "MyComposeApp.exe",
            windows = RsisWindowsSettings(
                perUserInstall = true,
                menu = true,
                menuGroup = "Acme",
                shortcut = true,
                customizer = {
                    variable("CHANNEL", "stable")
                }
            )
        )
    )
}
```

## 4. Gradle Plugin (`io.github.archivesteak.rsis`)

`settings.gradle.kts`:
```kotlin
pluginManagement {
    includeBuild("../../rsis_repo/sdk/kotlin")
}
```

`build.gradle.kts`:
```kotlin
import dev.rsis.sdk.*

plugins {
    id("io.github.archivesteak.rsis")
}

rsis {
    arch.set(TargetArch.X64)
    outputFile.set(layout.buildDirectory.file("rsis/MyApp-setup.exe"))
    installer {
        version = "1.0.0"
        autoUninstall = true
        section("Core") {
            file("payload/app.txt", "\$INSTDIR\\app.txt")
        }
    }
}
```

Run:
- `gradle validateRsisInstaller`
- `gradle dumpRsisIr` (or `-Prsis.disasm=true`)
- `gradle buildRsisInstaller`

## CLI Discovery Order

Matches `PROTOCOL.md`:
1. Explicit `rsisPath`
2. `RSIS_BIN`
3. `RSIS_EXECUTABLE`
4. `rsis` / `rsis.exe` on `PATH`
