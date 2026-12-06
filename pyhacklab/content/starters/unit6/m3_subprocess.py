# Mission 6.3: Run nmap from Python
import subprocess


def nmap_cmd(target, ports, xml_out):
    # TODO: return the command as a LIST of strings:
    #   nmap -sV -p <ports> -oX <xml_out> <target>
    return []


def run(cmd, timeout=600):
    # TODO: run cmd (a list) with subprocess.run. Capture its output as text.
    #       Return (return code, stdout). Never use shell=True.
    return 1, ""


if __name__ == "__main__":
    print(run(["id"]))
    print(nmap_cmd("192.168.56.101", "1-1024", "reports/scan.xml"))
