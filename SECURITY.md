# Reporting a security issue

Report issues privately to the maintainers of the exact repository that supplied your build. Use **Security → Report a vulnerability** if the repository has private reporting enabled. Otherwise use a private contact published by that maintainer. Avoid public issue reports with sensitive details.

Include the version, Windows build, installation type, expected behavior, observed impact and a minimal reproduction with synthetic data. Omit API keys, unredacted command lines, traffic captures, exports, credentials, machine names and private IP addresses.

## Trust boundaries

- Live monitoring and firewall actions require administrator rights. Install and launch from a trusted directory. Protect the release and its source of checksums.
- Windows DPAPI binds the credential file to the current account. Software running as that account can use its privileges. Revoke exposed provider keys at their source.
- The service runs under LocalSystem. It receives a restricted configuration and keeps the database in protected machine storage. The desktop performs online lookups and delivery.
- A display filter does not sanitize an evidence folder or a remote export. Treat incident material as sensitive.
- Before removing the service, undo temporary network restrictions and verify connectivity. Isolation may interrupt a remote support session.
- Dependencies and driver issues may also need a report to the appropriate upstream project.

See [release verification](docs/release.md) and [local storage](docs/service.md).
