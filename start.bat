@echo off
chcp 65001 >nul
cd /d "%~dp0"
title NetOnboard - 交换机自动纳管

echo.
echo   ==================================================
echo     NetOnboard  交换机 / 路由器 自动识别与纳管
echo   ==================================================
echo.

rem ---------- 1. 检查 Python ----------
where python >nul 2>nul
if errorlevel 1 (
  echo   [X] 没找到 python。
  echo       请先安装 Python 3.9+ ，安装时勾选 "Add python.exe to PATH"
  echo       下载: https://www.python.org/downloads/
  echo.
  pause
  exit /b 1
)

for /f "delims=" %%v in ('python -c "import sys;print(sys.version.split()[0])"') do set PYVER=%%v
echo   [1/4] Python %PYVER%  OK

rem ---------- 2. 检查端口 / 是否已在运行 ----------
python -c "import socket,sys;s=socket.socket();r=s.connect_ex(('127.0.0.1',8000));s.close();sys.exit(0 if r==0 else 1)" >nul 2>nul
if not errorlevel 1 (
  echo   [2/4] 服务已经在运行，直接打开页面 ...
  start "" http://127.0.0.1:8000
  echo.
  echo   浏览器已打开。要停止服务请双击 stop.bat
  echo.
  pause
  exit /b 0
)
echo   [2/4] 端口 8000 空闲  OK

rem ---------- 3. 检查依赖 ----------
python -c "import netmiko, jinja2, psutil, fastapi, uvicorn" >nul 2>nul
if errorlevel 1 (
  echo   [3/4] 依赖不全，正在安装（首次约 1-2 分钟）...
  python -m pip install -r requirements.txt
  if errorlevel 1 (
    echo   [X] 依赖安装失败。可试国内源:
    echo       python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
    echo.
    pause
    exit /b 1
  )
) else (
  echo   [3/4] 依赖已就绪  OK
)

rem ---------- 4. 启动 ----------
echo   [4/4] 启动中，浏览器会自动打开 ...
echo.
echo   地址 : http://127.0.0.1:8000
  echo   停止 : 关掉本窗口，或双击 stop.bat
echo   ------------------------------------------------
echo.

python -X utf8 -m netonboard web --port 8000 --open

echo.
echo   服务已停止。
pause
