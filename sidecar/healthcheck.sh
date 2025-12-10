#!/bin/sh
# Check if clamd is responsive
echo PING | nc -w 5 localhost 3310 | grep -q PONG
