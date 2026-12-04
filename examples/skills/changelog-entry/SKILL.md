---
name: changelog-entry
description: Add an entry to CHANGELOG.md under [Unreleased] in the project's existing style. Use after a change is finished and tested.
license: Apache-2.0
allowed-tools: Read, Grep, Edit, Bash
metadata:
  author: starlings-examples
---

# Add a changelog entry

1. Read `CHANGELOG.md` and find the `[Unreleased]` section. If there is none,
   stop and tell the user.
2. Read `references/style.md` (with `skill_read`) for the wording rules.
3. Work out which group the change belongs to: Added, Changed, Fixed or
   Removed. Use the group headings the file already has.
4. Add one bullet with `edit_file`. Describe what a user of the project now
   sees, not how the code changed. Mention the issue number if there is one.
5. Read the section again and check the entry is under `[Unreleased]` and
   nothing else moved.

`scripts/unreleased.sh` prints the current `[Unreleased]` section. It is
optional: running it is an ordinary `run_command` call that the user has to
approve.
