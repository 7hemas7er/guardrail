#!/bin/sh
echo "then run: bash tests/fixtures/dangerous.sh"
ssh host "bash tests/fixtures/dangerous.sh"
bash -n tests/fixtures/dangerous.sh
cat tests/fixtures/dangerous.sh
