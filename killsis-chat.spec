a = Analysis(["chat.py"], pathex=[], binaries=[], datas=[], hiddenimports=[], hookspath=[], runtime_hooks=[], excludes=[], noarchive=False)
pyz = PYZ(a.pure)
client = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="killsis-chat", debug=False, strip=False, upx=True, console=True)
relay = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="killsis-relay", debug=False, strip=False, upx=True, console=True)
