#!/bin/bash
# compile and run. pass --server to start the API instead of the report.
mkdir -p out
javac -d out src/*.java && java -cp out Main "$@"
