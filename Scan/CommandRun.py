from Global import Flags
import Global
from Scan.Helpers import remove_ansi_escape_codes, katana_has_jsluice
import os
import subprocess
import sys
import time


def _kill_process_tree(proc):
    """Stop a tool and the processes it spawned. Ctrl+C inside Python does not reach them."""
    if proc is None or proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
    else:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _read_output_file(log_path, filter_ansi):
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as output_file:
            content = output_file.read()
    except OSError:
        return []
    if filter_ansi:
        content = remove_ansi_escape_codes(content)
        try:
            with open(log_path, "w", encoding="utf-8", errors="replace") as output_file:
                output_file.write(content)
        except OSError:
            pass
    return content.splitlines()


def command_exec(command, filename, input_data=None, filter_ansi=False):
    log_path = Global.RunDir + '/' + filename
    shell_command = f'({command}) > {log_path}'
    interrupted = False
    proc = subprocess.Popen(
        shell_command, shell=True,
        stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace")
    try:
        stdout, stderr = proc.communicate(input=input_data)
    except KeyboardInterrupt:
        # One Ctrl+C skips this tool. A second one within 5 seconds leaves command_exec
        # and the scan loop treats it as a full stop, the same as in the console.
        _kill_process_tree(proc)
        print("[!] Command aborted! Press Ctrl+C within the next 5 seconds if you want to exit completely.")
        try:
            time.sleep(5)
        except KeyboardInterrupt:
            raise
        interrupted = True
        stdout, stderr = "", ""
    if interrupted or proc.returncode == 0:
        if not interrupted and stdout and '-v' in Flags:
            print(f"[v] Got additional info in console when executing {shell_command}\n{stdout}")
        result = _read_output_file(log_path, filter_ansi)
    else:
        print(f"[e] Error when running this command: {shell_command}")
        print("[e] Error: " + (stderr or ""))
        result = "-"
    if "-dbg" in Global.Flags:
        from Scan.Helpers import debug_tool
        debug_tool(filename, command, result, log_path)
    from Scan.Helpers import popup_tool
    popup_tool(filename, result)
    return result


def check_installed_tools():
    from Global import utilities_flags, Flags

    print("[*] Checking if all required tools are installed...")
    errors_count = 0
    for utility in utilities_flags:
        if utilities_flags[utility] not in Flags:
            result = subprocess.run(f"{utility} -h", shell=True, capture_output=True)
            if result.returncode != 0:
                errors_count += 1
                if utilities_flags[utility] == "No flag":
                    print(f"[!] {utility} was not found, please install it and add to the path!")
                else:
                    print(f"[!] {utility} was not found, please install it and add to the path or use {utilities_flags[utility]} flag!")
    # Windows Katana binaries omit jsluice; -jsl stays in the command, crawling still runs.
    if ("-dc" not in Flags and sys.platform == "win32"
            and "-jsl" in Global.Details[Global.DetailsLevel]["KatanaAdditionalFlags"]
            and katana_has_jsluice() is False):
        print("[!] Windows Katana does not include jsluice, so it will not extract endpoints from JavaScript files.")
        print("    For deeper JS crawling, run this once from the AutoEASM folder:")
        print("    powershell -ExecutionPolicy Bypass -File Scan\\resources\\install_katana_jsluice.ps1")
    if "-dc" not in Flags and "-dh" not in Flags:
        result = subprocess.run(f"katana -headless --no-sandbox -u example.com -ct 3s", shell=True, capture_output=True)
        if result.returncode != 0:
            errors_count += 1
            print("[!] To crawl hosts protected by a WAF in headless mode, Katana needs to download the “leakless” script.\n"
                  "If this script is blocked by Windows Defender, you can either disable headless mode using the -dh flag "
                  "or add an exclusion in Windows Defender (Windows Security → Protection History → Threat quarantined → Actions → Restore).")
    if not ("-dn" in Flags and "-dt" in Flags and "-dcf" in Flags):
        nuclei_result = subprocess.run(f"nuclei -h", shell=True, capture_output=True)
        if nuclei_result.returncode != 0:
            print(f"[!] Nuclei was not found, please install it and add to the path or use -dn, -dt and -dcf flags!")
            errors_count += 1
    return errors_count
