# Mission 1.6: Write your own functions
# This time there are no stubs. Write both functions yourself.

COMMON = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 139: "netbios-ssn", 445: "microsoft-ds",
    3306: "mysql", 5432: "postgresql",
}

# TODO 1: service_name(port, default="unknown")
#         return the name from COMMON, or default if the port isn't there

# TODO 2: label(port)
#         return text like "22/ssh". Call service_name() to get the name.

# TODO 3: under `if __name__ == "__main__":`, print label() for 21, 22, 3306 and 9999
