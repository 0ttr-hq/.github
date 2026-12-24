# Contributing to 0ttr

Shared contribution and documentation guidelines for open-source repositories under [0ttr-hq](https://github.com/0ttr-hq). Individual repositories may add project-specific build or test commands.

These guidelines are intentionally loose and will evolve as our projects grow.

## Filing issues

Open a GitHub issue for bugs, broken docs, or focused feature requests.

- **Bugs:** State what happened, what you expected, how to reproduce it, and your OS, language, or tool version.
- **Feature requests:** Describe the problem you are trying to solve before proposing an implementation.
- **Security vulnerabilities:** Do not open a public issue. Email [hello@0ttr.com](mailto:hello@0ttr.com) per our [Security Policy](SECURITY.md).

## Pull requests and quality bar

Keep pull requests small, focused, and easy to review. No Contributor License Agreement (CLA) is required; contributions are licensed under the repository's existing license.

**What makes a good PR:**

- Solves one clear problem or adds one well-scoped improvement.
- Includes tests for behavior changes and passes the repository's local checks (formatting, linting, and test suite).
- Explains what changed, why it changed, and how you verified it in the PR description.
- Matches the repository's scope and existing style.

**What gets closed or rejected:**

- Internal planning documents, business or competitive strategy memos, private operational runbooks, or scratch notes that do not belong in a public repository.
- Unverified AI-generated dumps, speculative rewrites, or drive-by formatting changes across unrelated files.
- Changes that hardcode private hostnames, internal chat links, personal paths, or credentials in docs, examples, or test fixtures.
- Large feature PRs opened without prior discussion when they change public APIs or architecture.

## Code style

Match the conventions already in the repository:

- Run the project's standard formatter and linter before opening a PR (for example, `gofmt` and `go vet` for Go, or the repo's configured checks).
- Prefer the standard library and minimal dependencies where practical.
- Keep diffs tight and avoid unrelated refactors in the same PR.

## Documentation standards

Public documentation exists to help users and contributors build, configure, run, and understand the software.

- **Public docs include:** Quickstarts, configuration flags, API or CLI references, architecture overviews, examples with generic placeholders, and troubleshooting steps.
- **Keep private:** Internal roadmaps, pricing or business strategy, private infrastructure details, internal hostnames, private chat channels, and internal review or workflow history.
- **Voice and style:** Put the result first. Use short sentences, concrete commands, and the Oxford comma. Avoid em-dashes, emoji, hype, and filler.

## Naming conventions

- **Studio:** Always write `0ttr` (lowercase with a leading digit zero, including at the start of a sentence). Never write `Ottr` or `0TTR`.
- **GitHub organization:** `0ttr-hq`.
- **Products:** Use each project's canonical casing (for example, `Holt` in prose and `holt` for the CLI and Go package).
- **Public separation:** Never reference internal company names, private codenames, or private infrastructure in public repositories, commit messages, or PR descriptions.

## Code of conduct

Participation in `0ttr-hq` repositories is governed by our [Code of Conduct](CODE_OF_CONDUCT.md). Be direct, be respectful, and critique code and ideas rather than people.
