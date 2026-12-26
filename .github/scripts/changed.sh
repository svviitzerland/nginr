#!/usr/bin/env bash
# What a change touches, from the names of its files on stdin.
#
#   site  only the website or notes for DeepWiki, nothing to build
#   docs  guides and their pictures, configs and links are tested
#   code  everything else, also when nothing is known
set -euo pipefail
what=
while IFS= read -r f; do
  case "$f" in
    site/llms.txt) what=docs ;;
    site/* | .devin/* | .github/og.html | .github/scripts/og.sh) what="${what:-site}" ;;
    docs/*.md | assets/* | README.md | CHANGELOG.md | CONTRIBUTING.md | SECURITY.md) what=docs ;;
    *) what=code; break ;;
  esac
done
echo "${what:-code}"
