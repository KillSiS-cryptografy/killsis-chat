@echo off
python -m pip install -r requirements.txt pyinstaller
python -m PyInstaller --noconfirm killsis-chat.spec
copy config.example.json dist\config.json
echo done: dist\killsis-chat.exe and dist\killsis-relay.exe
