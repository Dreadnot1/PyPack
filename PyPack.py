import sys
import os
import pyshark
import requests
import json
import tkinter as tk
from tkinter import filedialog

# Remember to replace this with your own public API key
API_KEY = os.getenv("VIRUSTOTAL")

tk.Tk().withdraw()

# Currently only accepts .pcapng files but may include more formats in the future
def choose_file():
    file_path = filedialog.askopenfilename()
    if not file_path.endswith('.pcapng'):
        print("Invalid file type!")
        sys.exit()
    else:
        return file_path

# VirusTotal API for reports on IP addresses
def virus_total(search):
    url = "https://www.virustotal.com/api/v3/ip_addresses/" + search
    
    headers = {
        "accept": "application/json",
        "x-apikey": API_KEY
    }
    
    # WARNING: limit of 4 requests per minute, and 500 total every 24 hours
    response = requests.get(url, headers=headers)
    
    print(response.text)
    
    # Lets the user save the results from the report
    print("Would you like to save the results to a text file?")
    print("(Y/n?)")
    while True:
        try:
            answer = input()
            if "y" in answer.lower():
                print("Save file to:")
                save_path2 = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
                with open(save_path2, "w") as report:
                    report_text = report.write(response.text)
                break
            else:
                print("Goodbye!")
                sys.exit()
        except:
            sys.exit()

# Intro to the script...
print("Welcome to PyPack! (current version: 1.0)")
print("Please modify the script to include your public API key if you want full functionality.")
print("Otherwise, you can save the IP addresses and submit them later at https://www.virustotal.com/gui/home/search")
print("For more information about keys, go here: https://docs.virustotal.com/reference/getting-started")
input("Press ENTER to get started...")
print("Please select a valid pcapng file:")

pcap_file = pyshark.FileCapture(choose_file(), display_filter='ip')

# Scrapes IPs from every packet, removes any duplicates, categorizes, then writes them to a new file
print("Save IP addresses from all packets?")
print("(Y/n?)")
while True:
    try:
        answer = input()
        if "y" in answer.lower():
            print("Choose name and location for your file..")
            save_path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text files", "*.txt"), ("All files", "*.*")])

            ip_set = set()
            unknown_ips = []
            local_ips = []

            with open(save_path, "w") as file:
                for packet in pcap_file:
                    ip_set.add(packet.ip.src)
                    ip_set.add(packet.ip.dst)

                for ip in ip_set:
                    converted_ip = str(ip)
                    if converted_ip.startswith("192"):
                        local_ips.append(ip)
                    else:
                        unknown_ips.append(ip)

                file_text = file.write("-List of Local IP addresses-" + "\n")
                i = 0
                while i < len(local_ips):
                    file_text = file.write(local_ips[i] + "\n")
                    i += 1

                file_text = file.write("-List of Unknown IP addresses-" + "\n")
                x = 0
                while x < len(unknown_ips):
                    file_text = file.write(unknown_ips[x] + "\n")
                    x += 1

            print("Addresses successfully saved!")
            break
        else:
            print("Goodbye!")
            sys.exit()
    except:
        sys.exit()

while True:
    try:
        print("Would you like to submit an IP to VirusTotal for analysis?")
        print("(Y/n?)")
        answer = input()
        if "y" in answer.lower():
            display_amount = int(input("How many IPs would you like to view? "))

            # Prints out desired number of IP addresses
            for num in range(display_amount):
                print(unknown_ips[num])

            search_ip = str(input("Type or copy-paste IP to search, then press Enter: "))
            virus_total(search_ip)
        else:
            print("Goodbye!")
            sys.exit()
    except:
        sys.exit()