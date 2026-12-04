Recon: map where an attacker can reach this project's own code, and propose slices to audit.

A slice is a small part of the application reached from one or a few entry points (for example an HTTP route and its handler, a file upload, a websocket message, a background job fed by user data). Give each slice its entry point files (paths relative to the project root), a short title, a description of the input it takes, and why it is worth auditing.

Find the entry points first: the server setup, the router and the route handlers. Use `list_directory`, `search_code` and `read_file`; do not read every file. Skip tests, build scripts, frontend-only code and dependencies.

Rank the slices: 1 is the slice most likely to hold an exploitable vulnerability in the project's own code. Propose at least {{sliceCount}} slices if the project has that many, and rank all of them. Attack focus catalog, for reference: {{catalog}}.

When you are done, call `report_slices`.
