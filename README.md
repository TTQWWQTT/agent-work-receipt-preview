# Agent Work Receipt · Agent 工作收據

Windows 本機的檔案變動收據。讓你跑完一次編譯、自動化或 AI 任務後，查到工作資料夾新增、修改、改名或消失了哪些檔案，以及最後多占多少邏輯空間。

## 快速試用

1. 在 Windows 11 x64 安裝含 Tkinter 的 Python 3.14。
2. 解壓原始碼，在目錄執行 `python desktop_native.py`，會開啟獨立視窗。
3. 選一個測試資料夾並開始監看。建立一個檔案，再建立並刪除另一個檔案；停止後開啟本機收據。
4. 需要從命令列重現時：`python receipt.py --folder "C:\Scratch" --duration 30`（資料夾須已存在）。建置與測試見下方。

### 收據怎麼看

- **檔案通知**：有可能重複或漏報，只能說明看到了變動，不能歸因給 Agent 或特定程式。
- **淨變化**：起訖快照的邏輯大小差，不等於磁碟可用空間變化。
- **暫存檔**：可記下建立後又刪除；大小沒取樣到時不是 0。樣本最大值不等於精確峰值。
- **紀錄不完整**：偵測到的通知缺口、上限或快照略過會在收據中提示。

這個首發候選版**只做一般權限的資料夾監看**，不附管理員追蹤、不顯示未證實的寫入者、不全機監控、不自動常駐。資料只留在本機。見[安全與隱私](SECURITY.md)、[合成收據](examples/synthetic-receipt.md)與[維護紀錄](CHANGELOG.md)。

## 測試、建置與貢獻

```powershell
python -m unittest discover -q
python -m pip install -r requirements-build.txt
python -m PyInstaller --noconfirm AgentWorkReceipt.spec
```

EXE 會在 `dist/AgentWorkReceipt/AgentWorkReceipt.exe`；原始碼檔不附預建二進位。可用 [回報指南](CONTRIBUTING.md) 提供合成重現資料。

MIT 授權，著作權署名 TTQWWQTT，詳見 [LICENSE](LICENSE)。
