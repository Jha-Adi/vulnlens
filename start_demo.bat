@echo off
REM VulnLens offline demo launcher: double-click this file to start the demo.
REM Forces the built-in mock LLM, so no internet, Ollama or API key is needed.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Virtual environment not found. Create it once with:
  echo     python -m venv .venv
  echo     .venv\Scripts\pip install -r requirements.txt
  echo Then double-click start_demo.bat again.
  pause
  exit /b 1
)
set LLM_PROVIDER=mock
echo ============================================================
echo  VulnLens demo (offline, mock LLM)
echo  Your browser will open at http://localhost:8501
echo  To stop: close this window or press Ctrl+C
echo ============================================================
".venv\Scripts\python.exe" -m streamlit run app.py
pause
