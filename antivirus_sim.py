"""
Basic Antivirus Simulation (Signature Scanner)
Student Project – Educational Purpose Only
Features:
- Scan local folder (with permission check)
- Scan remote folder (network share / UNC path)
- Compare file hashes (SHA256) with malware signatures
- Quarantine malicious files
"""

import os
import hashlib
import json
import shutil


def get_file_hash(filepath):
    """Return SHA256 hash of a file. Return None if error."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(4096):   # 4KB chunks
                sha256.update(chunk)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError, OSError) as e:
        print(f"  [ERROR] Cannot hash file: {filepath} – {e}")
        return None


def load_signatures(db_path="signatures.json"):
    """Load malware hashes from JSON. Return empty set if file missing."""
    try:
        with open(db_path, "r") as f:
            data = json.load(f)
            # Expecting {"malware_hashes": ["hash1","hash2",...]}
            return set(data.get("malware_hashes", []))
    except FileNotFoundError:
        print(f"[WARNING] {db_path} not found. No malware signatures loaded.")
        return set()
    except json.JSONDecodeError:
        print(f"[ERROR] {db_path} is not valid JSON.")
        return set()


def scan_folder(folder_path, malware_set):
    """
    Scan every file in folder (and subfolders).
    Returns list of malicious file paths.
    """
    if not os.path.exists(folder_path):
        print(f"[ERROR] Folder does not exist: {folder_path}")
        return []

    malicious_files = []
    total_files = 0
    print(f"\n[SCAN START] Scanning: {folder_path}\n")

    for root, dirs, files in os.walk(folder_path):
        for file in files:
            total_files += 1
            full_path = os.path.join(root, file)
            print(f"  [{total_files}] Checking: {full_path}")

            file_hash = get_file_hash(full_path)
            if file_hash is None:
                continue   # skip files that can't be hashed

            if file_hash in malware_set:
                print(f"    ⚠️  MALICIOUS DETECTED! Hash: {file_hash}")
                malicious_files.append(full_path)
            else:
                print(f"    ✅ Clean.")

    print(f"\n[SCAN DONE] Total files scanned: {total_files}")
    return malicious_files


def quarantine_files(file_list, quarantine_folder="quarantine"):
    """Move files to quarantine folder."""
    if not file_list:
        print("No files to quarantine.")
        return

    os.makedirs(quarantine_folder, exist_ok=True)
    for filepath in file_list:
        try:
            # Create unique name if duplicate filename exists
            base = os.path.basename(filepath)
            dest = os.path.join(quarantine_folder, base)
            counter = 1
            while os.path.exists(dest):
                name, ext = os.path.splitext(base)
                dest = os.path.join(quarantine_folder, f"{name}_{counter}{ext}")
                counter += 1
            shutil.move(filepath, dest)
            print(f"  [QUARANTINE] Moved: {filepath} -> {dest}")
        except Exception as e:
            print(f"  [ERROR] Failed to move {filepath}: {e}")


def ask_scan_permission(folder_path):
    """Ethical check: user must confirm they have permission to scan."""
    print("\n" + "="*50)
    print(f"📂 You want to scan: {folder_path}")
    print("⚠️  Make sure you own this folder or have permission from the owner.")
    print("Scanning without permission may be illegal.")
    answer = input("Do you have permission to scan? (yes/no): ").strip().lower()
    return answer == "yes"


def connect_remote_folder(remote_path, username=None, password=None):
    """
    Check if remote UNC path is accessible.
    For Windows: path like \\server\share or //server/share
    For Linux: you may need to mount first using 'mount' command.
    This function only checks existence (os.path.exists).
    Returns the path if accessible, else None.
    """
    # Convert //server/share to \\server\share for Windows
    if remote_path.startswith("//"):
        remote_path = remote_path.replace("/", "\\")
    
    # Try to access the remote folder
    if os.path.exists(remote_path):
        print(f"[CONNECT] Successfully connected to: {remote_path}")
        return remote_path
    else:
        print(f"[ERROR] Cannot access remote folder: {remote_path}")
        print("Possible issues: network down, wrong path, or insufficient permissions.")
        return None


def main():
    print("="*50)
    print("    BASIC ANTIVIRUS SIMULATION (Signature Scanner)")
    print("    Educational Project – Use Responsibly")
    print("="*50)

    # Ask user: local or remote scan?
    print("\nOptions:")
    print("  1. Scan a local folder (on this computer)")
    print("  2. Scan a remote folder (network share / UNC path)")
    choice = input("Enter choice (1 or 2): ").strip()

    malware_set = load_signatures()   # load hashes once

    if choice == "1":
        # ----- LOCAL FOLDER SCAN -----
        folder_input = input("\nEnter local folder path (or press Enter for current directory): ").strip()
        if folder_input == "":
            folder_path = os.getcwd()
            print(f"Using current working directory: {folder_path}")
        else:
            # Expand user home (~) and convert to absolute path
            folder_path = os.path.abspath(os.path.expanduser(folder_input))
        
        # Verify folder exists
        if not os.path.exists(folder_path):
            print(f"\n[ERROR] Folder does NOT exist: {folder_path}")
            print("Tips:")
            print("  - Use full path like C:\\Users\\YourName\\Desktop\\test")
            print("  - On Windows, use backslashes or forward slashes")
            print("  - Avoid trailing spaces")
            return
        
        # Ask permission
        if not ask_scan_permission(folder_path):
            print("[ABORT] Scan cancelled by user (permission denied).")
            return
        
        # Perform scan
        malicious = scan_folder(folder_path, malware_set)
        
    elif choice == "2":
        # ----- REMOTE FOLDER SCAN -----
        remote_path = input("\nEnter remote folder UNC path (e.g. //192.168.1.100/share or \\\\server\\folder): ").strip()
        username = input("Username (press Enter if none): ").strip() or None
        password = input("Password (press Enter if none): ").strip() or None
        
        # Note: username/password not used in basic os.path.exists – for advanced you'd need net use or paramiko
        if username or password:
            print("[INFO] Advanced authentication not implemented in this basic version.")
            print("      Please ensure the remote folder is already accessible (mapped drive or mounted).")
        
        connected = connect_remote_folder(remote_path, username, password)
        if connected is None:
            return
        
        if not ask_scan_permission(connected):
            print("[ABORT] Scan cancelled by user (permission denied).")
            return
        
        malicious = scan_folder(connected, malware_set)
        
    else:
        print("Invalid choice. Exiting.")
        return

    # Handle scan results
    if malicious:
        print(f"\n[!] {len(malicious)} malicious file(s) found:")
        for m in malicious:
            print(f"    - {m}")
        q_choice = input("\nMove these files to quarantine? (yes/no): ").strip().lower()
        if q_choice == "yes":
            quarantine_files(malicious)
        else:
            print("Files left untouched.")
    else:
        print("\n[+] No malware detected. Your files appear clean.")

    print("\n[END] Antivirus simulation finished.")


if __name__ == "__main__":
    main()