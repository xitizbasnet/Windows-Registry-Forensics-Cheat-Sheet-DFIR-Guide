# Windows Registry Forensics Cheat Sheet (DFIR Guide)

Welcome to my personal Digital Forensics and Incident Response (DFIR) reference guide for the Windows Registry. I put this guide together to streamline forensic investigations by documenting the most critical registry hives, artifacts, evidence of execution, USB tracking workflows, network history, and persistence mechanisms—complete with descriptions, step-by-step analysis processes, and practical examples.

Whether you are actively working a case, preparing for a certification, or building your own forensic methodology, feel free to use and adapt this guide.

## 📑 Table of Contents

* [Hive Locations & Overview](#-hive-locations--overview)
* [User Activity & Evidence of Execution](#-user-activity--evidence-of-execution)
* [ShellBags & Folder Navigation](#-shellbags--folder-navigation)
* [Persistence Mechanisms](#-persistence-mechanisms)
* [USB & Removable Device Forensics](#-usb--removable-device-forensics)
* [System, Network & NLA Artifacts](#-system-network--nla-artifacts)
* [Prefetch Configuration & Processing](#-prefetch-configuration--processing)
* [Recommended Tools](#-recommended-tools)

## 🗄 Hive Locations & Overview

Before analyzing keys, ensure you know which registry hive file corresponds to each root key:

| Root Key | File Path on Disk | 
| :--- | :--- | 
| `HKLM\SYSTEM` | `C:\Windows\System32\config\SYSTEM` | 
| `HKLM\SOFTWARE` | `C:\Windows\System32\config\SOFTWARE` | 
| `HKCU` | `%USERPROFILE%\NTUSER.DAT` | 
| `HKCU\SOFTWARE\Classes` | `%USERPROFILE%\AppData\Local\Microsoft\Windows\UsrClass.dat` | 

> **Tip:** `UsrClass.dat` plugs directly into `HKCU\SOFTWARE\Classes` when loaded by the OS.

## 👤 User Activity & Evidence of Execution

### 1. Explorer Activity

**Path:** `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer`

| Subkey | Description | Example / What to Look For | 
| :--- | :--- | :--- | 
| `\ComDlg32\LastVisitedPidlMRU` | Tracks applications used to open or save files via the Windows Open/Save dialog. | Shows `chrome.exe` or `notepad.exe` and the last folder path accessed by that app. | 
| `\ComDlg32\OpenSavePidlMRU` | Tracks specific files accessed via Open/Save dialogs, grouped by file extension. | Subkey `\.pdf` or `\*` containing `secret_report.pdf`. | 
| `\MountPoints2` | Tracks removable devices (USBs, network shares) mounted by this specific user. | GUID matching `{a1b2c3d4-...}` or UNC path `##server#share`. | 
| `\RecentDocs` | Tracks recently opened files and folders, categorized by extension. | Opening a `.docx` file updates `\RecentDocs\.docx` and `\RecentDocs`. | 
| `\RunMRU` | History of commands typed into the `Start → Run` dialog (`Win + R`). | Entries like `cmd\1`, `powershell\1`, or `\\10.0.0.5\c$\1`. | 
| `\TypedPaths` | Paths or URLs manually typed into the Windows Explorer address bar. | `url1` = `C:\Users\Admin\Desktop\Exfil` | 
| `\UserAssist` | Per-user evidence of **GUI program execution** (values are **ROT-13 encoded**). | `HRZR_EHACNGU` decodes to `UEME_RUNPATH` showing run count & last run time. | 
| `\WordWheelQuery` | Search terms entered into the Explorer search bar *(Win 11 22H2 / Server 2022 and earlier)*. | Searching for `passwords.txt` or `*.kdbx`. | 

### 2. Remote Desktop (RDP) Client History

**Path:** `HKCU\SOFTWARE\Microsoft\Terminal Server Client\Servers`

* **Description:** Tracks remote IP addresses or hostnames to which the user initiated an outbound RDP connection.
* **Forensic Process:**
  1. Navigate to `Servers`. Each subkey is a target IP/hostname (e.g., `192.168.1.50`).
  2. Check the `UsernameHint` value inside the subkey to see what username was used.

### 3. MuiCache (GUI Execution)

**Path:** `HKCU\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`

* **Description:** Stores friendly application names and paths for GUI applications executed by the user.
* **Important Note:** Provides **evidence of execution**, but contains **no execution timestamp** or run count.
* **Example:** `C:\Temp\mimikatz.exe.FriendlyAppName` = `mimikatz`

## 📂 ShellBags & Folder Navigation

ShellBags track folders a user has browsed—even if those folders have since been **deleted**, moved, or were located on a removable drive/network share.

**Primary Paths:**

* `HKCU\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\` *(Tracks Desktop, Local Drives, Removable Media, and Network/UNC Paths)*
* `HKCU\SOFTWARE\Microsoft\Windows\Shell\`

| Subkey | Description | 
| :--- | :--- | 
| `\BagMRU` | Explorer folder navigation history (hierarchical tree of browsed folders). | 
| `\Bags` | Explorer folder view settings (layout, columns, sorting, window size). | 

> **Forensic Process:** Use automated tools like **ShellBags Explorer** to parse the binary structures into a human-readable timeline showing `First Interacted` and `Last Interacted` timestamps.

## ⚓ Persistence Mechanisms

### 1. Run & RunOnce Keys

Programs listed here execute automatically upon user logon.

| Scope | Registry Path | 
| :--- | :--- | 
| **Current User Only** | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` & `\RunOnce` | 
| **All Users** | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` & `\RunOnce` | 

* **Example:** A value named `Updater` with data `"C:\Users\Bob\AppData\Roaming\malware.exe"`.

### 2. Scheduled Tasks (TaskCache)

**Path:** `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache`

* **`\Tree`:** Maps human-readable task names (e.g., `\Microsoft\Windows\UpdateCheck`) to their corresponding **GUIDs**.
* **`\Tasks`:** Keyed by **GUID**, storing metadata such as actions, triggers, and run times.
* **Forensic Value:** A very common attacker persistence mechanism. Registry entries in `TaskCache` can sometimes **survive even after the on-disk XML task file** (`C:\Windows\System32\Tasks`) is deleted.

## 🔌 USB & Removable Device Forensics

Tracking a USB device involves correlating artifacts across **both `SYSTEM`, `SOFTWARE`, and `NTUSER.DAT`**, as well as disk logs.

### Step-by-Step USB Investigation Workflow

#### Step 1: Identify Device Make, Model, and Serial Number

* `HKLM\SYSTEM\ControlSet00x\Enum\USB` → Look for **VID** (Vendor ID) and **PID** (Product ID), e.g., `VID_0781&PID_5581`.
* `HKLM\SYSTEM\ControlSet00x\Enum\USBSTOR` → Look for `Disk&Ven_<Vendor>&Prod_<Product>&Rev_<Version>\<iSerialNumber>`.
  * *Note: If the second character of the serial number is `&`, the OS generated the serial number (the device did not have a unique hardware serial).*

#### Step 2: Determine Connection & Removal Timestamps

**Path:** `HKLM\SYSTEM\ControlSet00x\Enum\USBSTOR\<Ven_Prod_Version>\<iSerialNumber>\Properties\{83da6326-9764-4088-9453-a1923f573b29}\####`

| Property ID | Meaning | OS Support & Notes | 
| :--- | :--- | :--- | 
| **`0064`** | **First Install** | Windows 7+ (Also found in `setupapi.dev.log`) | 
| **`0066`** | **Last Connected** | Windows 8+ (Also check Last Write Time of `\Enum\USB\VID_XXXX&PID_YYYY\<iSerialNumber>` and `\MountPoints2\{GUID}`) | 
| **`0067`** | **Last Removal** | Windows 8+ | 

> **Log Cross-Reference:** Check `C:\Windows\inf\setupapi.dev.log` and search for the `iSerialNumber` to confirm the exact **First Time Device Connected** timestamp.

#### Step 3: Map Drive Letter & Volume GUID

**Path:** `HKLM\SYSTEM\MountedDevices`

* Search for the `iSerialNumber` inside the binary data of `\DosDevices\<Letter>:` (e.g., `E:`) to find the **Drive Letter**.
* Search for the `iSerialNumber` inside `\??\Volume{GUID}` to obtain the **Volume GUID**.

#### Step 4: Find the Volume Name

**Path:** `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`

* Locate the key containing the `iSerialNumber` and read the `FriendlyName` value (e.g., `KINGSTON` or `WORK_BACKUP`).

#### Step 5: Identify the User Who Mounted the Device

**Path:** `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`

* Match the **Volume GUID** obtained in Step 3 against each user's `NTUSER.DAT`. If present, that user mounted/accessed the USB device.

#### Step 6: Volume Serial Number History (EMDMgmt)

**Path:** `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`

* *Note: This key is **ONLY** present if the system drive is **NOT an SSD** (traditionally used for ReadyBoost).*
* Locate the `iSerialNumber` to obtain the **Volume Serial Number (VSN)** in **decimal** format—convert it to **hexadecimal** to match standard forensic outputs.
* **Bonus:** Stores a complete history of VSNs even if the USB drive was formatted multiple times.

## 🌐 System, Network & NLA Artifacts

### 1. System Identification & Timezone

| Artifact | Registry Path | Forensic Use | 
| :--- | :--- | :--- | 
| **Time Zone** | `HKLM\SYSTEM\ControlSet00x\Control\TimeZoneInformation` | Essential for converting local timestamps (e.g., FAT/LNK/Logs) to UTC. | 
| **Computer Name** | `HKLM\SYSTEM\ControlSet00x\Control\ComputerName\ComputerName` | Confirms the hostname of the evidence machine. | 
| **Network Shares** | `HKLM\SYSTEM\ControlSet00x\services\LanmanServer\Shares` | Lists all configured SMB/network shares on the host. | 
| **Network Interfaces** | `HKLM\SYSTEM\ControlSet00x\services\Tcpip\Parameters\Interfaces` | Shows IP addresses, DHCP servers, DNS servers, and interface GUIDs. | 

### 2. Network Location Awareness (NLA)

Introduced in Windows Vista to manage network profiles and Windows Firewall rules. Great for proving a laptop connected to a specific Wi-Fi network (SSID) or corporate LAN.

**Path:** `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList`

* **`\Signatures\Unmanaged` & `\Managed`:** Record `DefaultGatewayMac`, `DnsSuffix`, `FirstNetwork` (SSID/Network Name), and `ProfileGuid`.
* **`\Profiles\{GUID}`:** Correlate using the `ProfileGuid` from Signatures to get `DateCreated`, `DateLastConnected`, and Network Type:
  * `0x06` = **Wired** (Ethernet)
  * `0x17` = **Broadband** (Cellular/WWAN)
  * `0x47` = **Wireless** (Wi-Fi)
* **`\Nla\Cache`:** Additional cached network profile data.

*(On pre-1803 Windows 10 systems, legacy HomeGroup data may also exist at `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\HomeGroup`.)*

## ⚡ Prefetch Configuration & Processing

While Prefetch files (`.pf`) are evidence-of-execution artifacts stored on disk (`C:\Windows\Prefetch`), their behavior is controlled by the Registry:

**Path:** `HKLM\SYSTEM\ControlSet00x\Control\Session Manager\Memory Management\PrefetchParameters`

| `EnablePrefetcher` Value | Description | 
| :--- | :--- | 
| **`0`** | Disabled | 
| **`1`** | Application prefetching enabled | 
| **`2`** | Boot prefetching enabled *(default on Windows Server 2003 only)* | 
| **`3`** | Application and Boot prefetching enabled *(default on Windows Client OS)* | 

### How Prefetch Processing Works

1. Task Scheduler invokes the Windows Disk Defragmenter every **3 days**.
2. When the system is idle, lists of files and directories referenced during the boot process and application startups are processed.
3. The processed result is saved to `Layout.ini` inside `C:\Windows\Prefetch`.
4. This layout is passed to Disk Defragmenter to reorder those files sequentially on the physical hard drive for faster loading.

## 🛠 Recommended Tools

* [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md) – GUI tool with built-in plugins for UserAssist, RunMRU, USBSTOR, and NetworkList.
* [**RECmd**](https://ericzimmerman.github.io/#!index.md) – Command-line batch registry parser for automated DFIR triage.
* [**ShellBags Explorer**](https://ericzimmerman.github.io/#!index.md) – Dedicated parser for `BagMRU` and `Bags`.
* [**RegRipper**](https://github.com/keydet89/RegRipper3.0) – Open-source Perl tool with hundreds of community forensic plugins.

---

*If you found this guide helpful for your investigations or studies, feel free to star this repository or open an issue/PR to suggest additional artifacts!*
