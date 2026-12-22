#!/usr/bin/env python3
# Test fixture: a program that names sudo in a variable and in a message, and launches
# nothing. Reading it as a command asked for a confirmation at every run.
import sys

if len(sys.argv) > 1:
    sudo = "sudo -n " if sys.argv[1] == "root" else ""
    print(sudo + "du -xsk .")
print("To install it (sudo, by hand): the archive, never the installer.")
