#!/bin/sh
# Its own folder is found when it runs.
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -n "$1" ]; then
  "$HERE/../dangerous.sh" --now
fi
