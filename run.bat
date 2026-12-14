@echo off
rem compile and run. pass --server to start the API instead of the report.
if not exist out mkdir out
javac -d out src\*.java && java -cp out Main %*
