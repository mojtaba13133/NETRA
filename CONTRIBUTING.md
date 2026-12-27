# Contributing to NETRA

Thank you for helping improve NETRA.

## Before you start

- Search existing issues before opening a new one.
- Use a focused issue or pull request for each change.
- For vulnerabilities, follow `SECURITY.md` instead of opening a public issue.
- By contributing, you agree that your contribution is licensed under GPL-3.0-only.

## Development setup

You need Windows 10 or 11, the .NET 10 SDK, and Git.

```powershell
dotnet restore NetWatch.sln --locked-mode
dotnet build NetWatch.sln -c Release --no-restore
dotnet test NetWatch.sln -c Release --no-build
```

Building does not require elevation. Running the application requires Administrator
privileges because NETRA subscribes to kernel ETW network events.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Keep changes small and consistent with the existing C# and WPF style.
3. Do not commit API keys, local databases, settings, build output, or captured traffic.
4. Build the solution in Release mode and describe how you tested the change.
5. Update documentation when behavior or configuration changes.

All checks must pass before a pull request can be merged.
