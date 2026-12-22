# Contributing to CodeClarity

Thank you for your interest in CodeClarity! The development guide lives in the
[Development section](https://www.codeclarity.io/development/) of the website:

- [Set up the development stack](https://www.codeclarity.io/development/set-up): git and Docker, then `make up`
  runs every part with hot reload.
- [Repositories and branches](https://www.codeclarity.io/development/repositories): the code lives in submodules,
  and a change across repositories uses the same branch name in each.
- [Make a change](https://www.codeclarity.io/development/make-a-change): branch, tests, pull request, the results
  gate and secret scanning.

To install CodeClarity rather than develop it, see the
[deployment guide](https://github.com/CodeClarityCE/deployment#readme).

## The essentials

- **Pull requests go into `develop`**, in the repository that holds the code (most code is in a submodule, such as
  `api` or `frontend`). `main` only receives releases.
- **Run `make hooks` once** after cloning: it scans every commit for secrets.
- **Run the API's and frontend's scripts from the repository root**, such as `pnpm --filter ./api test`, not from
  inside `api/` or `frontend/` ([#567](https://github.com/CodeClarityCE/codeclarity-dev/issues/567)).
- **Report security vulnerabilities privately**, as the [security policy](SECURITY.md) explains, never in a public
  issue.
- **Everyone follows the [Code of Conduct](CODE_OF_CONDUCT.md).**

## License

CodeClarity is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE.txt)
(AGPL-3.0-or-later). By contributing, you agree that your contributions are licensed under the same terms. You keep
the copyright of your contributions.

## Community and Support

- [Join our Discord server](https://discord.gg/5m6qrxrVzc)
