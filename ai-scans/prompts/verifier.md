Verify one finding another probe reported. Assume it is false until the code proves otherwise.

Finding {{findingId}} (attack focus: {{attackFocus}}):
{{finding}}

Read the code yourself: do not trust the finding's explanation, quotes or line numbers. Look for what would make it false: input that never reaches the sink, validation, escaping, parameterisation, an authentication or authorisation check, dead code, or code that only tests or tooling run.

Confirm it only if you can trace the whole path from attacker-controlled input to the sink in code you have read, and give every step of that source-to-sink path with its file and line. Otherwise refute it and say why. Do not report new findings here.

When you are done, call `report_verdict` instead of `report_findings`.
