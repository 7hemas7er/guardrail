#!/bin/sh
# Beside it there is a harmless dangerous.sh, in the folder of the session another one.
cd "$(dirname "$0")"
bash dangerous.sh
