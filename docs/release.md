# Build and verify NETRA

Use Windows x64, PowerShell 7.2 or newer, Git, Python 3 and the x64 .NET 10 SDK. Start in the repository root. Building, unit tests and the isolated release checks run without administrator permissions.

## Development checks

```powershell
dotnet restore NetWatch.sln --locked-mode
dotnet build NetWatch.sln -c Release --no-restore
dotnet test NetWatch.sln -c Release --no-build
dotnet package list --project NetWatch.sln --include-transitive --vulnerable --no-restore
dotnet run --project tests/NetWatch.Smoke -c Release -- artifacts/screens
python tools/build_guide.py
```

The WPF check creates isolated fixtures and renders the real windows. Review the English, Persian and Arabic screenshots before copying selected PNGs to `docs/images`. Keep private traffic and machine screenshots out of the repository. The handbook generator embeds the typeface and its notice. Keep the supplied NETRA artwork in `docs/images` and the Windows icon in `src/NetWatch/Resources/app.ico`.

## Produce the three packages

```powershell
pwsh -NoProfile -File tools/Publish-NETRA.ps1 -VerifySetup
```

The script restores the locked dependency graph, runs tests, publishes the self-contained runtime to a fresh directory, copies documentation and license metadata, compiles Setup, then creates the portable and source archives. The optional `-PackageSource` accepts a local NuGet mirror. A trusted local Inno Setup 6 compiler can be selected with `-Compiler`. The default path downloads a checksum-pinned NuGet compiler package, verifies its NuGet signature and extracts it in the build workspace. The compiler stays out of the app packages. The [Persian translation](https://github.com/jrsoftware/issrc/blob/2e0e2d7abff09c81de67daf4c2dcba10c5ff32ab/Files/Languages/Unofficial/Farsi.isl) by Peyman Mohammadi is pinned independently. Setup is built with [Inno Setup](https://jrsoftware.org/isinfo.php).

The outputs under `artifacts/NETRA-2.1.0` are the installer, portable ZIP, corresponding source ZIP and `SHA256SUMS.txt`. A separate staging directory is retained for diagnosis. The release script accepts a clean source extraction without a Git checkout. Run it from a clean workspace and inspect the source ZIP before publication.

With `-VerifySetup`, the same Inno script also produces an isolated test installer. It installs twice under a new staging directory, compares the payload, replays benign and mixed events, then runs the uninstaller. This build omits machine registration, shortcuts, automatic GUI launch and privileged service operations. It never uses the production installation path. Do not publish the package-check executable.

## Upgrade and rollback

1. Save open edits. Close any earlier tray session. Keep a protected backup of the Windows profile data and use a consistent SQLite backup for live history.
2. Run the new installer, keep **Open NETRA** selected and confirm the collector update if offered. The service uses the same registration and database. Monitoring pauses briefly if the service restarts. A previously stopped service stays stopped.
3. Check Status and confirm the timestamp advances. Review any older desktop shortcuts and sign-in tasks. The Start menu entry created by Setup points to the installed desktop.
4. The two editions use the same local Windows profile. NETRA reads the encrypted vault created by Radbin 2.0.0. Editing credentials in NETRA updates the format. Keep a protected backup for rollback. The first launch migrates legacy protected settings into `settings.credentials.dat`. Keep that file and the Windows profile together. A failed migration leaves the original material intact. Revoke a compromised credential with its provider.
5. The collector keeps versioned application folders. If a replacement cannot start, the updater attempts to restore the previous service command. Before a manual downgrade, check schema compatibility and restore a matching backup. Do not run two collectors on the same host.

The portable first-run wizard leaves driver and service installation to Setup. It can use an existing compatible collector. Extract to a trusted directory and run `NETRA.exe` there. Portable use still creates per-user state and requires elevation for capture.

## Release gate

- Match the published version to the tag. Run the suite, isolated setup test and [live checks](validation.md).
- Review the dependency report, licenses, online provider terms and the Npcap prompt. Npcap is downloaded from its vendor when requested. Its free installer is interactive.
- On a disposable Windows machine verify production UAC, startup language, service setup and migration, Start menu shortcuts, restart, removal and the recovery path. Protect test captures.
- Sign production binaries and the installer using your release certificate if available. The included build scripts produce unsigned outputs. Sign payload files before packaging and regenerate checksums after signing.
- Inspect every archive for settings, traffic, keys, caches, personal paths and temporary output. Distribute corresponding source with the binaries under GPL-3.0-only. Compare checksums using `Get-FileHash -Algorithm SHA256`.
- Publish from the intended repository only. CI stores build artifacts and requires a separate release decision.
