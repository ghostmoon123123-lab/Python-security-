# Mission 2.1: Grab the failed logins
# Open data/auth.log in your editor first and skim it.


def failed_lines(path):
    # TODO: return every line that contains "Failed password",
    #       without the newline at the end
    return []


if __name__ == "__main__":
    lines = failed_lines("data/auth.log")
    print(len(lines), "failed logins")
    for line in lines[:3]:
        print(line)
