@echo off
setlocal
REM 用法示例:
REM   local\omnidl.bat health
REM   local\omnidl.bat grab "https://example.com/..."
REM 提示：若分享口令含双引号或 & 等 cmd 元字符，建议直接调用:
REM   python local\omni_remote.py grab --stdin
chcp 65001 >nul
set PYTHONUTF8=1
python "%~dp0omni_remote.py" %*
endlocal
