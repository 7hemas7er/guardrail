#!/bin/sh
bash "$(dirname "$0")/../harmless.sh"
bash "$0" again
bash tests/fixtures/launchers/harmless-loop.sh
