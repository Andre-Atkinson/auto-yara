.
\auto-yara.ps1 \
   [-CatalogUrl "https://ransomware.live/yara"] \
This PowerShell script automates the download of YARA rule files from [ransomware.live](https://ransomware.live). It discovers the currently published rule links from the public YARA catalog page, downloads them directly into a target directory, logs success and failure, and keeps a small manifest so stale managed files can be cleaned up on the next run.

---

## 🛠 Features

- Discovers only the groups that currently expose YARA rules on the public catalog page
- Downloads the published `.yar` and `.yara` files directly from ransomware.live
- Downloads rules directly into:  
   `C:\Program Files\Veeam\Backup and Replication\Backup\YaraRules`
- Generates an audit log with success and error messages
- Removes stale files from previous managed runs unless `-SkipCleanup` is used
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
   .\auto-yara.ps1
   ```

3. **Check Audit Log**

   After execution, review `download_log.txt` in the script directory.

4. **Optional Test Target**

   If you want to validate the script without writing into `Program Files`:

   ```powershell
   .\auto-yara.ps1 -TargetDir "C:\Temp\Yara"
   ```

## ⚙️ Parameters

```powershell
.\auto-yara.ps1 \
  [-CatalogUrl "https://www.ransomware.live/yara"] \
  [-TargetDir "C:\Program Files\Veeam\Backup and Replication\Backup\YaraRules"] \
  [-LogFile ".\download_log.txt"] \
   [-SkipCleanup] \
   [-EnvPath ".\.env"] \
   [-CreateJob] \
   [-CreateJobTargetHost "linux-target.example.com"] \
   [-CreateJobTargetDir "/incoming/yara"] \
   [-CreateJobSourceHost "veeam-proxy.example.com"] \
   [-CreateJobDescription "Managed by auto-yara.ps1"] \
   [-SkipVeeamJobStart]
```

- `CatalogUrl`: Source page used to discover rule links.
- `TargetDir`: Destination folder for downloaded rules.
- `LogFile`: Path to the audit log.
- `SkipCleanup`: Keeps older managed files instead of removing rules that disappeared from the source catalog.
- `EnvPath`: Path to the Veeam PowerShell settings file.
- `CreateJob`: When the configured Veeam job is missing, create it instead of only logging a warning.
- `CreateJobTargetHost`: Required with `-CreateJob` when the job does not already exist. Managed Veeam target host name used for the new file copy job.
- `CreateJobTargetDir`: Required with `-CreateJob` when the job does not already exist. Target folder used for the new file copy job.
- `CreateJobSourceHost`: Optional Windows source host override for job creation. If omitted, the script tries to match the current machine automatically.
- `CreateJobDescription`: Optional description applied when the job is auto-created.
- `SkipVeeamJobStart`: Downloads rules but skips the Veeam job object sync and job start step.

---

## 🔑 Veeam PowerShell Settings

The live Veeam environment exposes `Yara_Job` through the Veeam PowerShell module as a `Copy` job, not through the REST jobs endpoints. The main script now uses the local `Veeam.Backup.PowerShell` module to:

- connect to the Veeam server,
- find the `Yara_Job` file copy job,
- replace the job source objects with one entry per downloaded rule file,
- start the file copy job.

Use the example files in this repository as templates:

- `.env.example`
- `New-VeeamPasswordFile.ps1`

Create a real encrypted password file with:

```powershell
.\New-VeeamPasswordFile.ps1 -OutputPath .\veeam-api-password.enc
```

This uses Windows DPAPI, so the generated `.enc` file can only be decrypted by the same Windows user on the same machine.

If `.env` is present and `-SkipVeeamJobStart` is not used, the main script will:

- connect with `Connect-VBRServer`,
- resolve `VEEAM_JOB_NAME` exactly, or `VEEAM_JOB_ID` if you set it,
- optionally create the configured file copy job when it is missing and `-CreateJob` is used,
- replace the existing file copy job objects with the current downloaded rule files,
- start the resolved file copy job,
- print the currently available `Copy` jobs when the configured job cannot be found.

Supported `.env` settings:

- `VEEAM_SERVER`: Veeam backup server host name.
- `VEEAM_PORT`: Optional PowerShell connection port. Defaults to `9392`.
- `VEEAM_JOB_NAME`: File copy job name, for example `Yara_Job`.
- `VEEAM_JOB_ID`: Optional exact job ID override. Avoid this for rebuilt file copy jobs because the ID changes when the job is recreated.
- `VEEAM_USERNAME`: Veeam account name. If you provide only `username`, the script uses `.\username` when connecting.
- `VEEAM_PASSWORD_FILE`: Path to the encrypted password file.

Example create run:

```powershell
.\auto-yara.ps1 -CreateJob -CreateJobTargetHost "linux-target.example.com" -CreateJobTargetDir "/incoming/yara"
```

Optional source host and description can be supplied only on the runs that need creation.

If `-CreateJob` is omitted, the script keeps the current behavior and only logs that the configured job was not found.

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
   -ExecutionPolicy Bypass -File "C:\Path\To\auto-yara.ps1"
     ```
5. Click **OK** to save the task.

---

## 📁 Output Structure

```
project/
│
├── auto-yara.ps1
├── download_log.txt
```

The target directory also gets a `.auto-yara.manifest.json` file used to track which files were managed by the last successful run.

---

## 🔒 License

This script is provided "as is" under the MIT License. Use at your own discretion.

---

## 📫 Support

For issues, open a GitHub issue or contact your system administrator.
