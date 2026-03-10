@echo off
echo Starting n8n from project root directory...
echo Working directory: %~dp0
cd /d %~dp0
echo Enabling Execute Command node...
set NODES_EXCLUDE=[]
n8n start