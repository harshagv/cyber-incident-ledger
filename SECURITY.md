# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's
[private vulnerability reporting](https://github.com/harshagv/cyber-incident-ledger/security/advisories/new),
not in a public issue. Expect an acknowledgement within a week. Fixes are released on `main`; there
are no versioned releases to backport to.

In scope:

- the pipeline (`collectors/`, `pipeline/`, `tools/`) and its workflows in `.github/workflows/`;
- the website in `site/` as built and served at <https://cyber-incident-ledger.harshagv.me>;
- data that could harm someone: an entry that names a private individual, links to leaked data,
  a leak site, a paste site or a dump, or copies an article. These can also be reported in a
  public issue if they hold nothing sensitive in themselves.

Out of scope: the third-party sites the ledger links to, and findings that need a compromised
maintainer account or GitHub itself.

## How the project is hardened

**Fetched content is untrusted.** Every collector:

- caps response size and sets request timeouts;
- checks the expected format before parsing (no HTML where JSON is expected), and parses XML with
  `defusedxml`;
- never passes fetched text to `eval`, a shell or a template engine;
- builds candidates that are validated against the JSON Schema before anything is written.

**Every source is reached politely.** Requests send a descriptive User-Agent, follow each source's
published rate limit, and are made only where the source's terms and robots.txt allow it (see
[docs/SOURCES.md](docs/SOURCES.md)). Paywalled content is never fetched, and bot protection is never
worked around.

**What gets stored.** Headlines, summaries of at most 50 words written for this project, and links.
Links are http(s) only, and the validator blocks paste sites and known leak sites.

**The optional LLM summary** (off by default) treats advisory text as hostile. The text is passed
as delimited data, the model has no tools, its output must match a JSON schema, and output with a
URL that is not a source, more than 50 words, markup or copied text is rejected in favour of the
template summary. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#optional-llm-summary).

**Secrets.** API keys live in GitHub Secrets, go only into request headers, and are never logged.
Logs carry status codes and URLs only.

**Workflows:**

- every action is pinned to a full commit SHA, and Dependabot keeps actions, pip and npm current;
- `permissions: {}` at the top of each workflow, with each job granted only what it needs;
- no `pull_request_target`, and checkouts do not keep credentials except in the update job, which
  must push its data commit;
- `step-security/harden-runner` audits network egress on every job;
- Python dependencies are installed from hash-locked files (`--require-hashes`), and npm with
  `npm ci --ignore-scripts`;
- CodeQL, OpenSSF Scorecard and dependency review run on the repository.

**The website** is static and has:

- a strict Content Security Policy in a meta tag (`default-src 'none'`, scripts and styles only
  from its own origin, no inline styles);
- no third-party trackers, analytics, fonts or CDNs; the font is self-hosted;
- Subresource Integrity on anything external, of which there is currently none;
- data rendered as escaped text, never as raw HTML.
