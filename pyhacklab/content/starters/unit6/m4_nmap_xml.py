# Mission 6.4: Parse nmap's XML
#   Look at data/nmap_sample.xml first. Each port looks like:
#   <port protocol="tcp" portid="21">
#     <state state="open" .../>
#     <service name="ftp" product="vsftpd" version="2.3.4" .../>
#   </port>
import xml.etree.ElementTree as ET


def parse_nmap(path):
    # TODO: return a list of dicts, one per OPEN port, sorted by port:
    #   {"host": "192.168.56.101", "port": 21, "proto": "tcp",
    #    "service": "ftp", "product": "vsftpd", "version": "2.3.4"}
    #   port is an int. Missing attributes become "".
    return []


if __name__ == "__main__":
    for svc in parse_nmap("data/nmap_sample.xml"):
        print(svc)
