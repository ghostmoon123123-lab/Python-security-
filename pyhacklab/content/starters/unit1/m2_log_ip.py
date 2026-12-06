# Mission 1.2: Pull the IP out of a log line
#
# A function is a named recipe. It takes input (here: line) and hands
# back a result with `return`. You'll write whole functions in 1.6.
# For now, just replace the bodies.


def get_ip(line):
    # TODO: return the word that comes right after "from"
    return ""


def get_port(line):
    # TODO: return the word after "port", as a number (int)
    return 0


sample = "Failed password for root from 10.9.8.7 port 51122 ssh2"
print(get_ip(sample), get_port(sample))
