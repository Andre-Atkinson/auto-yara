
# 🔐 YARA Rule Downloader for Ransomware.Live API

This PowerShell script automates the download of YARA rule files from [ransomware.live](https://ransomware.live) using their public API. It fetches rules for known ransomware families, logs success/failure, and copies the rules to a Veeam-compatible directory for integration with **Veeam Backup & Replication**.

---

## 🛠 Features

- Downloads `.yara` rule files from the official ransomware.live API
- Uses a predefined list of ransomware families (Akira, BlackCat, Conti, etc.)
- Saves rules to a local folder (`yara_rules`)
- Copies rules to:  
  `C:\Program Files\Veeam\Backup and Replication\Backup\YaraRules`
- Generates an audit log with success and error messages
- Can be scheduled for daily execution using Windows Task Scheduler

---

## ⚙️ Requirements

- PowerShell 5.1+  
- Internet access (for downloading YARA rules)
- Administrator privileges (to write to `Program Files`)
- Veeam installed

---

## 🚀 Usage

1. **Run as Administrator**  
   Open PowerShell with admin rights.

2. **Execute Script**

   ```powershell
   .\Download-YaraRules.ps1
   ```

3. **Check Audit Log**

   After execution, review `download_log.txt` in the script directory.

---

## 🕒 Task Scheduler Setup (Optional)

To run this script automatically every day:

1. Open **Task Scheduler** → *Create Task*
2. Under **General**:
   - Check: "Run with highest privileges"
3. Under **Triggers**:
   - New → Daily → Choose your preferred time
4. Under **Actions**:
   - Action: *Start a program*
   - Program/script: `powershell.exe`
   - Arguments:
     ```
     -ExecutionPolicy Bypass -File "C:\Path\To\Download-YaraRules.ps1"
     ```
5. Click **OK** to save the task.

---

## 📁 Output Structure

```
project/
│
├── Download-YaraRules.ps1
├── yara_rules/
│   └── *.yara
├── download_log.txt
```

---

## 🔒 License

This script is provided "as is" under the MIT License. Use at your own discretion.

---

## 📫 Support

For issues, open a GitHub issue or contact your system administrator.
