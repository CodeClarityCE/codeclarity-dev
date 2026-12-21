# The MCP server is a read-only client of the API, run by the assistant's host

An AI assistant could not read CodeClarity's results without a member's sign-in or a hand-written script against the API. We add an MCP server, `service-mcp` (submodule `clients/mcp`), that answers an assistant's questions about one organization: its projects and analyses, an analysis's findings, malicious packages and licenses, why a dependency is there, what to fix next and what a vulnerability is.

It is a client of the API, like the CLI and the GitHub Action, not part of an instance:

- It reaches the instance only through the API, with an Organization token of scope `read`, read from the CLI's variables (`CODECLARITY_URL`, `CODECLARITY_ORG`, `CODECLARITY_TOKEN`). The API decides what the token may read; the server adds no access rule of its own.
- Every tool only reads, and says so in its MCP annotations.
- The assistant's host starts it as a stdio process; it logs JSON to stderr. It has no Compose service, and `scripts/release-all.sh` does not bump it: its pointer moves by PR.
- Each tool returns a summary, not the API's answer: one raw finding is several KB of CVSS details and import paths, which would fill the assistant's context. Tools that read an analysis default to the project's most recent ended one, since a token has no session to remember a choice.
- It is written in TypeScript with the api's tooling and style, on the reference MCP SDK, and ships as the image `codeclarityce/service-mcp` through `node-image.yml`.

## Considered Options

- A Go server next to the CLI, reusing its client: the MCP TypeScript SDK is the reference one, and the API's types and tooling are TypeScript.
- An MCP endpoint inside the API: the instance would serve a new protocol and transport, and every operator would run it whether or not anyone uses an assistant; as a client, it needs nothing from the instance that the API does not already offer.
- Returning the API's answers as they are: they would cost the assistant most of its context, and change shape whenever the API does.

## Consequences

- A change to an API response that a tool reads breaks the tool. The unit tests use recorded responses, so they do not notice; `pnpm test:integration` calls every tool on a real instance and does.
- A tool can only read what an Organization token of scope `read` can read. A new tool on a route a `read` token cannot reach needs that route opened first, as #363 did for an analysis's results.
- Leaving out what the API hides by default (excepted, contradicted and retired findings) is the tools' default too, and their descriptions say so, so an assistant does not report a project as clean when findings are only hidden.
