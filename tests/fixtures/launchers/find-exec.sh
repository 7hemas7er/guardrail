#!/bin/bash
find . -name x -exec bash tests/fixtures/dangerous.sh {} \;
