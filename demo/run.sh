#!/usr/bin/env bash
# A short, offline demo of Sanigit.
#   bash demo/run.sh
# Builds a throwaway Git repo in a temp folder with two fake secrets that are
# generated at random on each run (nothing real, nothing committed here):
#   - a GitHub-style token that was committed, then deleted (it stays in history)
#   - an AWS-style secret key sitting in a file that was never committed
# Then runs sanigit on it. Needs git and python3 3.8+. No network.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SANIGIT="$HERE/../sanigit.py"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
R="$WORK/myapp"
git init -q -b main "$R"
g() { git -C "$R" -c user.name=demo -c user.email=demo@example.com "$@"; }

rnd() { python3 -c 'import secrets,string,sys; a=sys.argv[2]; print("".join(secrets.choice(a) for _ in range(int(sys.argv[1]))))' "$1" "$2"; }
ALNUM="$(python3 -c 'import string; print(string.ascii_letters + string.digits)')"

mkdir -p "$R/src"
printf 'import os\n\nTOKEN = "%s"\n' "ghp_$(rnd 36 "$ALNUM")" > "$R/src/client.py"
g add -A && g commit -qm "Add GitHub client"
printf 'import os\n\nTOKEN = os.environ["GITHUB_TOKEN"]\n' > "$R/src/client.py"
g commit -qam "Read the token from the environment"
printf 'aws_secret_access_key: %s\n' "$(rnd 40 "$ALNUM+/")" > "$R/config.yaml"

echo "\$ git log --oneline"
g log --format='%h %s'
echo
echo "\$ sanigit . --umbral high"
set +e
(cd "$R" && python3 -B "$SANIGIT" . --umbral high 2>&1)
code=$?
set -e
echo
echo "\$ echo \$?"
echo "$code"
