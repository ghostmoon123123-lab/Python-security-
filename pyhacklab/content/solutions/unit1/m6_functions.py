# Mission 1.6: Write your own functions (answer)

COMMON = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 139: "netbios-ssn", 445: "microsoft-ds",
    3306: "mysql", 5432: "postgresql",
}


def service_name(port, default="unknown"):
    return COMMON.get(port, default)


def label(port):
    return f"{port}/{service_name(port)}"


if __name__ == "__main__":
    for p in [21, 22, 3306, 9999]:
        print(label(p))
