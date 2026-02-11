# PyPack
Simple python script that analyzes packet capture files from Wireshark, scrapes the source and destination IPv4 addresses using [pyshark](https://github.com/KimiNewt/pyshark), and produces a list of unique IP addresses. 


You can then submit any or all of these addresses to VirusTotal through the command line using an integrated public API.

__Please note: you’ll need to modify the script to include your own key to use this functionality. Here's their [official documentation](https://docs.virustotal.com/docs/api-overview).__

PyPack will quickly show if any security vendors flagged the address as malicious, and the reports can be saved to a text file.

It's only intended as a beginner’s networking tool, as similar results can be achieved using Wireshark statistics. As a result, this tool will likely never be updated ever again. Life goes on!
