#!/bin/sh
# Print the [Unreleased] section of CHANGELOG.md in the current directory.
awk '/^## \[Unreleased\]/{on=1; print; next} /^## \[/{on=0} on' CHANGELOG.md
