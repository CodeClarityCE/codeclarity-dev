# Update work is tracked with holds, not tickets

Available updates are listed for the whole organization and leave the list once a project's current analysis resolves the target version, so taking one needs no tracked work. The only state a user records is a hold: a decision not to take an update of a package or update group, in one project or in every project, with a reason, an optional link to an external issue and a bound (the held version, the held major line, or a date) after which the update comes back. Most updates are taken in a short morning pass, and a ticket's assignee, due date and status would be overhead on each of them, while the updates that need following are exactly the ones that cannot be taken yet.

## Considered Options

- Use tickets of the unused `UPGRADE` type, with a tag for blocked ones: tickets are tied to remediations and service level targets (ADR 0016), and one ticket per update would flood the board just as automatic remediation tickets would.
- A per-user "seen" or "dismissed" flag: hides an update for one person without saying why, and nobody notices when the reason no longer holds.

## Consequences

A hold on an update group covers every package in it; to hold one member alone, it leaves the group first. If assigned, dated update work is wanted later, it is an addition to tickets, not a replacement for holds.
