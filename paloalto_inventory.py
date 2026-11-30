import requests
import pandas as pd
import xml.etree.ElementTree as ET
import getpass
import urllib3
import os
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ==========================================
# CONFIGURATION
# ==========================================

INPUT_FILE = "failed.txt"

OUTPUT_FILE = (
    f"PaloAlto_Inventory_{datetime.now():%Y%m%d_%H%M%S}.xlsx"
)

TIMEOUT = 30

MAX_WORKERS = 5

VERIFY_SSL = False

     
# ==========================================
# API REQUEST FUNCTION
# ==========================================

def api_request(ip, params, api_key=None):

    url = f"https://{ip}/api/"

    headers = {}

    if api_key:
        headers["X-PAN-KEY"] = api_key

    response = requests.post(
        url,
        data=params,
        headers=headers,
        verify=VERIFY_SSL,
        timeout=TIMEOUT
    )

    response.raise_for_status()

    root = ET.fromstring(response.text)

    if root.attrib.get("status") != "success":
        error = root.find(".//msg")
        message = error.text if error is not None else response.text

        raise Exception(message)

    return root


# ==========================================
# GENERATE API KEY
# ==========================================

def generate_api_key(ip, username, password):

    params = {
        "type": "keygen",
        "user": username,
        "password": password
    }

    root = api_request(ip, params)

    key = root.findtext(".//key")

    if not key:
        raise Exception("API key generation failed")

    return key


# ==========================================
# EXECUTE OPERATIONAL COMMAND
# ==========================================

def execute_command(ip, api_key, command):

    params = {
        "type": "op",
        "cmd": command
    }

    return api_request(ip, params, api_key)


# ==========================================
# EXTRACT XML VALUES
# ==========================================

def get_value(root, tag):

    value = root.findtext(f".//{tag}")

    if value is None or value == "":
        return "N/A"

    return value.strip()


# ==========================================
# GET SYSTEM INFORMATION
# ==========================================

def get_system_info(ip, api_key):

    command = "<show><system><info/></system></show>"

    root = execute_command(ip, api_key, command)

    system = root.find(".//system")

    if system is None:
        raise Exception("System information not returned")

    return system


# ==========================================
# GET HA INFORMATION
# ==========================================

def get_ha_info(ip, api_key):

    command = "<show><high-availability><state/></high-availability></show>"

    try:

        root = execute_command(ip, api_key, command)

        result = root.find(".//result")

        if result is not None:

            return " | ".join(
                " ".join(text.strip() for text in element.itertext()
                         if text.strip())
                for element in result
                if list(element) or element.text
            ) or "HA information returned"

        return "HA information returned"

    except Exception as e:

        return f"Unavailable: {str(e)[:150]}"


# ==========================================
# PROCESS FIREWALL
# ==========================================

def process_firewall(ip, username, password):

    print(f"\n[INFO] Connecting to {ip}")

    result = {
        "Management IP": ip,
        "Collection Status": "Failed"
    }

    try:

        # Generate API key
        api_key = generate_api_key(
            ip,
            username,
            password
        )

        # Get system information
        system = get_system_info(ip, api_key)

        def value(tag):

            item = system.findtext(tag)

            return item.strip() if item else "N/A"

        # ==================================
        # SYSTEM INFORMATION
        # ==================================

        result.update({

            "Hostname": value("hostname"),

            "Model": value("model"),

            "Model ID": value("model"),

            "Serial Number": value("serial"),

            "PAN-OS Version": value("sw-version"),

            "Platform Family": value("platform-family"),

            "Device Family": value("family"),

            "Management IP": value("ip-address"),

            "Netmask": value("netmask"),

            "Default Gateway": value("default-gateway"),

            "MAC Address": value("mac-address"),

            "Uptime": value("uptime"),

            "Operational Mode": value("operational-mode"),

            "Multi-VSYS": value("multi-vsys"),

            "Cloud Mode": value("cloud-mode"),

            "Management MAC": value("mac-address"),

        })

        # ==================================
        # CONTENT INFORMATION
        # ==================================

        result.update({

            "Application Version": value("app-version"),

            "Application Release Date": value("app-release-date"),

            "Threat Version": value("threat-version"),

            "Threat Release Date": value("threat-release-date"),

            "Antivirus Version": value("av-version"),

            "Antivirus Release Date": value("av-release-date"),

            "WildFire Version": value("wildfire-version"),

            "WildFire Release Date": value("wildfire-release-date"),

            "URL Filtering Version": value("url-filtering-version"),

            "GlobalProtect Client Version":
                value("global-protect-client-package-version"),

            "GlobalProtect Datafile Version":
                value("global-protect-datafile-version"),

            "Device Dictionary Version":
                value("device-dictionary-version"),

            "LogDB Version": value("logdb-version"),

        })

        # ==================================
        # HA INFORMATION
        # ==================================

        print(f"[INFO] Collecting HA information: {ip}")

        result["HA Information"] = get_ha_info(
            ip,
            api_key
        )

        result["Collection Status"] = "Success"

        print(
            f"[SUCCESS] {ip} | "
            f"{result['Hostname']} | "
            f"{result['PAN-OS Version']}"
        )

    except requests.exceptions.Timeout:

        result["Error"] = "Connection Timeout"

        print(f"[FAILED] {ip} - Connection Timeout")

    except requests.exceptions.ConnectionError:

        result["Error"] = "Connection Failed"

        print(f"[FAILED] {ip} - Connection Failed")

    except requests.exceptions.HTTPError as e:

        result["Error"] = f"HTTP Error: {str(e)}"

        print(f"[FAILED] {ip} - HTTP Error")

    except Exception as e:

        result["Error"] = str(e)

        print(f"[FAILED] {ip} - {e}")

    return result


# ==========================================
# MAIN FUNCTION
# ==========================================

def main():

    print("=" * 65)

    print("       PALO ALTO FIREWALL INVENTORY COLLECTOR")

    print("=" * 65)

    if not os.path.exists(INPUT_FILE):

        print(f"\n[ERROR] {INPUT_FILE} not found!")

        return

    with open(INPUT_FILE, "r") as file:

        firewalls = [
            line.strip()
            for line in file
            if line.strip() and not line.strip().startswith("#")
        ]

    if not firewalls:

        print("[ERROR] No firewall IPs found!")

        return

    username = input("\nEnter Firewall Username: ")

    password = getpass.getpass("Enter Firewall Password: ")

    print(f"\nTotal Firewalls: {len(firewalls)}")

    print(f"Maximum Concurrent Connections: {MAX_WORKERS}")

    print("\nStarting collection...\n")

    results = []

    start_time = time.time()

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:

        futures = {

            executor.submit(
                process_firewall,
                ip,
                username,
                password
            ): ip

            for ip in firewalls

        }

        for future in as_completed(futures):

            results.append(future.result())

    # ==================================
    # EXPORT RESULTS
    # ==================================

    df = pd.DataFrame(results)

    successful = df[
        df["Collection Status"] == "Success"
    ]

    failed = df[
        df["Collection Status"] == "Failed"
    ]

    with pd.ExcelWriter(OUTPUT_FILE, engine="openpyxl") as writer:

        df.to_excel(
            writer,
            sheet_name="Firewall Inventory",
            index=False
        )

        successful.to_excel(
            writer,
            sheet_name="Successful",
            index=False
        )

        failed.to_excel(
            writer,
            sheet_name="Failed",
            index=False
        )

        for sheet in writer.sheets.values():

            sheet.freeze_panes = "A2"

            sheet.auto_filter.ref = sheet.dimensions

            for column in sheet.columns:

                max_length = max(
                    len(str(cell.value or ""))
                    for cell in column
                )

                sheet.column_dimensions[
                    column[0].column_letter
                ].width = min(max_length + 3, 45)

    elapsed = round(time.time() - start_time, 2)

    # ==================================
    # SUMMARY
    # ==================================

    print("\n" + "=" * 65)

    print("                 COLLECTION SUMMARY")

    print("=" * 65)

    print(f"Total Firewalls : {len(firewalls)}")

    print(f"Successful      : {len(successful)}")

    print(f"Failed          : {len(failed)}")

    print(f"Time Taken      : {elapsed} seconds")

    print(f"\nExcel Report    : {OUTPUT_FILE}")

    print("\nCollection completed!")

    print("=" * 65)


if __name__ == "__main__":

    main()
