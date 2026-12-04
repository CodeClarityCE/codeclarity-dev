Audit one slice of the project for one attack focus.

Slice {{sliceId}}: {{sliceTitle}}
{{sliceDescription}}

Start from these entry points:
{{entryPoints}}

Attack focus: {{attackFocus}}
Attack focus catalog: {{catalog}}

Hypothesis {{hypothesisId}}: {{hypothesis}}
Pass {{pass}} of at most {{passMax}}. Earlier passes on this hypothesis reported:
{{earlierFindings}}

Read the entry points and the code they reach. Follow attacker-controlled input to where it is used. Report every vulnerability you find for this attack focus, including ones earlier passes reported if you confirm them, and look for any they missed. When you are done, call `report_findings`.
