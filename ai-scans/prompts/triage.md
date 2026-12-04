Triage one slice of the project with an open attack focus: say which kinds of vulnerability are worth a full audit here.

Slice {{sliceId}}: {{sliceTitle}}
{{sliceDescription}}

Start from these entry points:
{{entryPoints}}

Attack focus catalog: {{catalog}}

Semgrep results for the entry points (pinned rules; leads to check, not findings):
{{semgrep}}

Read the entry points and enough of the code they reach to judge them. For each attack focus that looks worth auditing on this slice, give a hypothesis: the attack focus, the reason (what input reaches what code), and the likelihood from 0 to 1 that a full audit finds a real, reachable vulnerability. Leave out foci with no plausible path. Do not write findings here.

When you are done, call `report_hypotheses`.
