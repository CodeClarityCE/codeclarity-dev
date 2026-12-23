<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/CodeClarityCE/identity/main/logo/vectorized/logo_name_white.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/CodeClarityCE/identity/main/logo/vectorized/logo_name_black.svg">
  <img alt="CodeClarity logo" src="https://raw.githubusercontent.com/CodeClarityCE/identity/main/logo/vectorized/logo_name_black.svg">
</picture>

# CodeClarity

**Secure your software, empower your team.**

[![License](https://img.shields.io/github/license/codeclarityce/codeclarity-dev)](LICENSE.txt)
[![Website](https://img.shields.io/badge/Website-Visit-blue)](https://www.codeclarity.io)

CodeClarity is an open-source, self-hosted **software composition analysis (SCA)** platform. It builds the SBOM of your projects, finds their vulnerable dependencies and checks their licenses, without your code ever leaving your servers: a self-hosted alternative to Snyk, Black Duck and Aikido.

**[Install](#install)** · **[Documentation](https://www.codeclarity.io/docs/intro)** · **[Website](https://www.codeclarity.io)** · **[Contributing](CONTRIBUTING.md)** · **[Security](https://github.com/CodeClarityCE/codeclarity-dev/security/policy)** · **[Discord](https://discord.gg/5m6qrxrVzc)**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/overview-dark.png">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/overview-light.png">
  <img alt="CodeClarity features: vulnerabilities from NVD, OSV, GCVE and FriendsOfPHP with CVSS, EPSS and CISA KEV; Fix next upgrade ranking; SBOM with CycloneDX export; license compliance; remediation tickets; CI/CD CLI with SARIF; GitHub and GitLab import; custom analyzers; CodeQL code scanning; policies; self-hosted" src=".github/assets/overview-light.png">
</picture>

## Features

- **SBOM**: a full inventory of direct and transitive dependencies, with outdated and deprecated packages flagged. Export it as CycloneDX 1.6, CSV, JSON or HTML.
- **Vulnerability detection**: dependencies matched against NVD, OSV, GCVE and FriendsOfPHP advisories, scored with CVSS and prioritized with EPSS and the CISA Known Exploited Vulnerabilities catalog. A match that another source contradicts is hidden, not dropped, so you can still review it.
- **Fix next**: the upgrades that fix the most, ranked across every project of the organization, so you know where to start.
- **License compliance**: every license in your dependency tree, classified as permissive or copyleft and checked against your license policy.
- **Remediation tickets**: turn a fix into a ticket, track it to done, and sync it to ClickUp.
- **CI/CD integration**: the `codeclarity` CLI analyses a project from any pipeline, writes SARIF for GitHub code scanning, and fails the build at a severity you choose. See the [CLI guide](https://github.com/CodeClarityCE/backend#cli).
- **GitHub and GitLab**: import repositories from GitHub, GitLab.com or your own GitLab instance, or upload a project.
- **Custom analyzers**: chain analysis plugins into your own analyzers, add CodeQL static analysis, and run them on a schedule.
- **Self-hosted and private**: runs on your own machine, down to a Raspberry Pi 5 with 8 GB. No telemetry: nothing is sent home.

### Supported ecosystems

| Language   | Package managers | SBOM | Vulnerabilities | Licenses |
| ---------- | ---------------- | ---- | --------------- | -------- |
| JavaScript | npm, yarn, pnpm  | Yes  | Yes             | Yes      |
| PHP        | Composer         | Yes  | Yes             | Yes      |

## Install

CodeClarity runs with Docker Compose on `linux/amd64` or `linux/arm64`, with 4 vCPUs and 8 GB of memory or more.

1. Download `docker-compose.yaml` and `env.example` from the [latest deployment release](https://github.com/CodeClarityCE/deployment/releases).
2. Save `env.example` as `.env` and set `DOMAIN` to the name of your instance.
3. Start it, then create the first user:

   ```bash
   docker compose up -d
   docker compose run --rm api create-user --email you@example.com --name "Your Name" --password 'a-long-password'
   ```

Open `https://<DOMAIN>` and log in. The [deployment guide](https://github.com/CodeClarityCE/deployment#readme) covers TLS, ports, secrets, self-hosted GitLab, monitoring, upgrades and the support matrix.

## Develop

To work on CodeClarity itself, you need git and Docker:

```bash
git clone --recursive https://github.com/CodeClarityCE/codeclarity-dev.git
cd codeclarity-dev
make hooks
make up
```

Then open <https://localhost> and log in with the dev account. Every part reloads on save. The [development guide](https://www.codeclarity.io/development/) has the rest: the dev account, make commands, repositories, tests and pull requests.

## How it works

A Vue web app and a NestJS API sit in front of Go services that talk over RabbitMQ. When you start an analysis, the dispatcher sends the project through the plugins of its analyzer (SBOM, vulnerabilities, licenses, CodeQL), and each plugin writes its results to PostgreSQL. A knowledge database holds the vulnerability, package and license data, kept current from its sources. See [Architecture](https://www.codeclarity.io/development/architecture).

## How it compares

|                                  | CodeClarity    | Snyk                  | Black Duck | Aikido                | Dependency-Track     |
| -------------------------------- | -------------- | --------------------- | ---------- | --------------------- | -------------------- |
| Open source                      | Yes (AGPL-3.0) | No                    | No         | No                    | Yes (Apache-2.0)     |
| Runs on your own servers         | Yes            | No                    | Yes        | No                    | Yes                  |
| Builds the SBOM from your source | Yes            | Yes                   | Yes        | Yes                   | No, it imports SBOMs |
| Price                            | Free           | Free tier, paid plans | Paid       | Free tier, paid plans | Free                 |

## Documentation

- [User documentation](https://www.codeclarity.io/docs/intro): using the platform
- [Deployment guide](https://github.com/CodeClarityCE/deployment#readme): installing and running an instance
- [Development guide](https://www.codeclarity.io/development/) and [project docs](docs/README.md): architecture, decisions and internals
- [Glossary](GLOSSARY.md): the words the project uses, and what they mean

## Community and support

- Questions and discussion: [Discord](https://discord.gg/5m6qrxrVzc)
- Bugs and feature requests: [GitHub issues](https://github.com/CodeClarityCE/codeclarity-dev/issues/new/choose)
- Security vulnerabilities: report them privately, as the [security policy](https://github.com/CodeClarityCE/codeclarity-dev/security/policy) explains
- Contributing: start with [CONTRIBUTING.md](CONTRIBUTING.md)

## License

CodeClarity is free software under the [GNU Affero General Public License v3.0 or later](LICENSE.txt).
