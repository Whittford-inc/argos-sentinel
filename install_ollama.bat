@echo off
cd /d "%~dp0"
echo Installing Ollama and the Llama model for Argos. Log: install_ollama.log
(
 where ollama >nul 2>&1 || winget install -e --id Ollama.Ollama --accept-package-agreements --accept-source-agreements --silent
 set "PATH=%PATH%;%LOCALAPPDATA%\Programs\Ollama"
 ollama --version
 ollama pull llama3.1:8b
 ollama list
) > install_ollama.log 2>&1
echo Done. Result written to install_ollama.log
timeout /t 5 >nul
