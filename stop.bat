@echo off
chcp 65001 >nul
title NetOnboard - 停止服务
echo.
echo   正在查找监听 8000 端口的进程 ...

set FOUND=0
for /f "tokens=5" %%p in ('netstat -ano ^| findstr /r /c:"TCP.*:8000 .*LISTENING"') do (
  echo   结束进程 PID %%p
  taskkill /PID %%p /F >nul 2>nul
  set FOUND=1
)

if "%FOUND%"=="0" (
  echo   没有发现运行中的服务，可能已经停止。
) else (
  echo   服务已停止。
)
echo.
pause
