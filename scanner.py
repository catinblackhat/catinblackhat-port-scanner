import socket
import ipaddress
import errno
import itertools
import threading
from typing import NamedTuple
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor, as_completed
from time import perf_counter

try:
    from pyfiglet import Figlet
except ImportError:
    Figlet = None


# ==========================================
# CATINBLACKHAT CONFIGURATION
# ==========================================

VERSION = "1.1"
TIMEOUT = 0.75
MAX_WORKERS = 50
DEFAULT_START_PORT = 1
DEFAULT_END_PORT = 1000


# ==========================================
# COLORS
# ==========================================

GREEN = "\033[92m"
BLUE = "\033[94m"
YELLOW = "\033[93m"
BOLD = "\033[1m"
RESET = "\033[0m"


# ==========================================
# TARGET (IPv4 OR IPv6)
# ==========================================

class Target(NamedTuple):
    name: str       # what the user typed (host part only)
    family: int     # socket.AF_INET or socket.AF_INET6
    ip: str         # resolved IP address
    scope_id: int   # IPv6 zone/scope ID (0 for IPv4 and global IPv6)

    @property
    def version_label(self):
        return "IPv6" if self.family == socket.AF_INET6 else "IPv4"

    def sockaddr(self, port):
        # IPv6 sockets need a 4-tuple; IPv4 sockets need a 2-tuple.
        if self.family == socket.AF_INET6:
            return (self.ip, port, 0, self.scope_id)
        return (self.ip, port)


# ==========================================
# DISPLAY THE ASCII BANNER
# ==========================================

def show_banner():
    # Use PyFiglet when installed; fall back to readable text otherwise.
    if Figlet is not None:
        title = Figlet(font="slant", width=100).renderText("CATINBLACKHAT")
    else:
        title = "CATINBLACKHAT\n"
        print(f"{YELLOW}[!]{RESET} PyFiglet is not installed; showing a plain-text banner.")

    print()
    print(GREEN + BOLD + title + RESET)
    print(f"{GREEN}{'═' * 62}{RESET}")
    print(f"{BLUE}{BOLD}          TCP|UDP PORT SCANNER  //  VERSION {VERSION}{RESET}")
    print(f"{GREEN}{'═' * 62}{RESET}")
    print(f"  {BLUE}Author{RESET} : {YELLOW}CATINBLACKHAT{RESET}")
    print(f"  {BLUE}Type{RESET}   : TCP / UDP Port Scanner (IPv4 + IPv6)")
    print(f"{GREEN}{'═' * 62}{RESET}\n")


# ==========================================
# ANIMATED SCANNING INDICATOR
# ==========================================

class Spinner:
    # Keep the animation in one managed thread so it can be stopped cleanly.
    def __init__(self):
        self._stop_event = None
        self._thread = None

    def _animate(self, stop_event):
        symbols = itertools.cycle(["|", "/", "-", "\\"])

        while not stop_event.wait(0.1):
            print(
                f"\r{GREEN}[{next(symbols)}]{RESET} {BLUE}Scanning{RESET}",
                end="",
                flush=True,
            )

    def start(self):
        # Do not start another animation if one is already running.
        if self._thread is not None and self._thread.is_alive():
            return

        self._stop_event = threading.Event()
        self._thread = threading.Thread(
            target=self._animate,
            args=(self._stop_event,),
            daemon=True,
        )
        self._thread.start()

    def stop(self):
        # Stop and wait for the animation thread before writing another line.
        if self._stop_event is not None:
            self._stop_event.set()

        if self._thread is not None:
            self._thread.join()

        print("\r" + " " * 35 + "\r", end="", flush=True)

    def write(self, message):
        # Pause the animation while printing scan results.
        self.stop()
        print(message)
        self.start()


# ==========================================
# VALIDATE AND RESOLVE THE TARGET
# ==========================================

def _as_ip_literal(text):
    # Return True if text is an IPv4/IPv6 literal (brackets allowed for IPv6).
    candidate = text.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]

    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return None

    return candidate


def _extract_host(user_input):
    # Pull the host out of an IP, domain name, or full URL.
    # Bare IPv6 addresses contain colons, so check for a literal first;
    # urlsplit would mistake part of the address for a port number.
    literal = _as_ip_literal(user_input)
    if literal is not None:
        return literal, True

    try:
        address = user_input if "://" in user_input else "//" + user_input
        host = urlsplit(address).hostname
    except ValueError as exc:
        raise ValueError("Invalid target format.") from exc

    if not host or any(char.isspace() for char in host):
        raise ValueError("Enter a valid IP address, domain, or URL.")

    # A URL such as http://[2001:db8::1]:8080/ yields an IPv6 literal here.
    return host, _as_ip_literal(host) is not None


def resolve_target(user_input):
    # Returns a list of Target objects (one per unique resolved address).
    user_input = user_input.strip()

    if not user_input:
        raise ValueError("Target cannot be empty.")

    host, is_literal = _extract_host(user_input)

    try:
        results = socket.getaddrinfo(
            host,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
            # Never do a DNS lookup for something that is already an IP.
            flags=socket.AI_NUMERICHOST if is_literal else 0,
        )
    except socket.gaierror as exc:
        raise ValueError(
            f"Could not resolve '{host}'. Check the hostname or DNS."
        ) from exc

    targets = {}
    for family, _type, _proto, _canon, sockaddr in results:
        if family == socket.AF_INET6:
            target = Target(host, family, sockaddr[0], sockaddr[3])
        elif family == socket.AF_INET:
            target = Target(host, family, sockaddr[0], 0)
        else:
            continue
        # dict keeps the original order and removes duplicates.
        targets[(target.family, target.ip, target.scope_id)] = target

    if not targets:
        raise ValueError("No IPv4 or IPv6 address was found.")

    return list(targets.values())


def choose_target(candidates):
    # Pick one address to scan from everything the target resolved to.
    v4 = [t for t in candidates if t.family == socket.AF_INET]
    v6 = [t for t in candidates if t.family == socket.AF_INET6]

    if v4 and v6:
        # The target has both address types, so let the user pick.
        print(f"\n{GREEN}[*]{RESET} This target has both IPv4 and IPv6 addresses.")

        while True:
            print(f"{BLUE}Select IP version:{RESET}")
            print(f"  {BLUE}1.{RESET} IPv4 ({v4[0].ip})")
            print(f"  {BLUE}2.{RESET} IPv6 ({v6[0].ip})")
            answer = input(f"{BLUE}Choice [1]: {RESET}").strip() or "1"

            if answer == "1":
                pool = v4
                break
            if answer == "2":
                pool = v6
                break

            print(f"{YELLOW}[!]{RESET} Invalid choice. Enter 1 or 2.\n")
    else:
        pool = v4 or v6

    # Scan only the first resolved address of the chosen version.
    if len(pool) > 1:
        print(
            f"{YELLOW}[!]{RESET} Multiple {pool[0].version_label} addresses found."
        )
        print(f"{GREEN}[*]{RESET} Using {BLUE}{pool[0].ip}{RESET}")

    return pool[0]


# ==========================================
# GET AND VALIDATE THE PORT RANGE
# ==========================================

def get_port_range():
    # Keep asking until the user provides a valid starting port.
    while True:
        start_input = input(
            f"{BLUE}Starting port [{DEFAULT_START_PORT}]: {RESET}"
        ).strip()

        try:
            start_port = int(start_input or DEFAULT_START_PORT)
        except ValueError:
            print(f"{YELLOW}[!]{RESET} Enter a whole number for the starting port.")
            continue

        if not 1 <= start_port <= 65535:
            print(f"{YELLOW}[!]{RESET} Starting port must be between 1 and 65535.")
            continue

        break

    # Keep asking until the ending port is valid and not below the start.
    while True:
        end_input = input(
            f"{BLUE}Ending port [{DEFAULT_END_PORT}]: {RESET}"
        ).strip()

        try:
            end_port = int(end_input or DEFAULT_END_PORT)
        except ValueError:
            print(f"{YELLOW}[!]{RESET} Enter a whole number for the ending port.")
            continue

        if not 1 <= end_port <= 65535:
            print(f"{YELLOW}[!]{RESET} Ending port must be between 1 and 65535.")
            continue

        if end_port < start_port:
            print(
                f"{YELLOW}[!]{RESET} Ending port cannot be less than "
                "the starting port. Please try again."
            )
            continue

        break

    return start_port, end_port


# ==========================================
# SCAN ONE TCP PORT
# ==========================================

def scan_tcp_port(target, port):
    try:
        # Create and automatically close a TCP socket (IPv4 or IPv6).
        with socket.socket(target.family, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            result = sock.connect_ex(target.sockaddr(port))

            if result == 0:
                return port, "OPEN", None

            # A connection refusal commonly indicates a closed port.
            if result in (errno.ECONNREFUSED, 10061):
                return port, "CLOSED", None

            # Other failed connections may be filtered or unreachable.
            return port, "UNKNOWN", None

    except socket.timeout:
        return port, "UNKNOWN", None
    except OSError as exc:
        return port, "ERROR", str(exc)


# ==========================================
# SCAN ONE UDP PORT
# ==========================================

def scan_udp_port(target, port):
    try:
        # Create a UDP socket. UDP has no TCP-style handshake.
        with socket.socket(target.family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect(target.sockaddr(port))
            sock.send(b"")

            try:
                # A reply means a service responded to this probe.
                sock.recv(1024)
                return port, "OPEN", None
            except socket.timeout:
                # A missing reply cannot confirm that the port is open or closed.
                return port, "OPEN_OR_FILTERED", None

    except ConnectionRefusedError:
        return port, "CLOSED", None
    except OSError as exc:
        # Some systems report an ICMP port-unreachable response this way.
        if (
            getattr(exc, "winerror", None) == 10054
            or exc.errno == errno.ECONNREFUSED
        ):
            return port, "CLOSED", None
        return port, "ERROR", str(exc)


# ==========================================
# RUN THE SELECTED SCAN
# ==========================================

def run_scan(target, start_port, end_port, protocol):
    # Choose the scanner for the selected protocol.
    scan_function = scan_tcp_port if protocol == "TCP" else scan_udp_port
    total_ports = end_port - start_port + 1

    open_ports = []
    closed_count = 0
    unknown_count = 0
    error_count = 0
    interrupted = False

    start_time = perf_counter()

    print(
        f"\n{GREEN}[*]{RESET} Starting {BLUE}{BOLD}{protocol}{RESET} scan "
        f"({target.version_label}) on ports {BLUE}{start_port}-{end_port}{RESET}"
    )
    print(f"{GREEN}[*]{RESET} Starting scan\n")

    spinner = Spinner()
    spinner.start()
    futures = []

    try:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            try:
                # Submit tasks individually so already-submitted work can be cancelled.
                for port in range(start_port, end_port + 1):
                    futures.append(
                        executor.submit(scan_function, target, port)
                    )

                # Process results as they finish.
                for future in as_completed(futures):
                    port, status, error = future.result()

                    if status == "OPEN":
                        open_ports.append(port)
                        spinner.write(
                            f"{GREEN}[+]{RESET} {BLUE}{port}/{protocol}{RESET}  "
                            f"{GREEN}OPEN{RESET}"
                        )
                    elif status == "CLOSED":
                        closed_count += 1
                    elif status in ("UNKNOWN", "OPEN_OR_FILTERED"):
                        unknown_count += 1
                    elif status == "ERROR":
                        error_count += 1
                        spinner.write(
                            f"{YELLOW}[!]{RESET} Port {BLUE}{port}{RESET}: {error}"
                        )

            except KeyboardInterrupt:
                interrupted = True
                # Stop the animation and cancel tasks that have not started.
                spinner.stop()
                for future in futures:
                    future.cancel()
                print(f"\n{YELLOW}[!]{RESET} Scan interrupted by user.")

    finally:
        spinner.stop()

    if interrupted:
        return False

    # Sort open ports for a readable summary.
    open_ports.sort()
    elapsed = perf_counter() - start_time

    print(f"\n{GREEN}{'═' * 50}{RESET}")
    print(f"{BLUE}{BOLD}            {protocol} ({target.version_label}) SCAN SUMMARY{RESET}")
    print(f"{GREEN}{'═' * 50}{RESET}")
    print(f"  {BLUE}Ports checked{RESET} : {total_ports}")
    print(f"  {BLUE}Open ports{RESET}    : {GREEN}{len(open_ports)}{RESET}")
    print(f"  {BLUE}Closed ports{RESET}  : {closed_count}")
    print(f"  {BLUE}Unknown{RESET}       : {unknown_count}")
    print(f"  {BLUE}Errors{RESET}        : {error_count}")
    print(f"  {BLUE}Elapsed time{RESET}  : {elapsed:.2f} seconds")

    if open_ports:
        print(f"\n{GREEN}Open ports:{RESET}")
        for port in open_ports:
            print(f"  * {BLUE}{port}/{protocol}{RESET}")

    if protocol == "UDP" and unknown_count:
        print(
            f"\n{YELLOW}[!]{RESET} UDP results can be ambiguous: "
            "no response may mean open or filtered."
        )

    # If nothing at all answered over IPv6, the likely cause is the local
    # network rather than the target.
    if (
        target.family == socket.AF_INET6
        and not open_ports
        and closed_count == 0
        and (unknown_count + error_count) == total_ports
    ):
        print(
            f"\n{YELLOW}[!]{RESET} No IPv6 response on any port. "
            "Check that your network has working IPv6 connectivity."
        )

    print(f"{GREEN}{'═' * 50}{RESET}")
    return True


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():
    show_banner()

    # Keep asking until the target is valid and resolves successfully.
    while True:
        target_input = input(
            f"{BLUE}Enter an IPv4/IPv6 address, domain, or website URL: {RESET}"
        )

        try:
            candidates = resolve_target(target_input)
            break
        except ValueError as exc:
            print(f"\n{YELLOW}[!]{RESET} {exc}")
            print(f"{BLUE}Please enter a valid target and try again.\n{RESET}")

    target = choose_target(candidates)

    # The port-range function also retries invalid input until it is valid.
    start_port, end_port = get_port_range()

    protocol_options = {
        "1": ["TCP"],
        "2": ["UDP"],
        "3": ["TCP", "UDP"],
    }

    # Keep asking until the user chooses a valid scan type.
    while True:
        print(f"\n{BLUE}Select scan type:{RESET}")
        print(f"  {BLUE}1.{RESET} TCP")
        print(f"  {BLUE}2.{RESET} UDP")
        print(f"  {BLUE}3.{RESET} Both")

        choice = input(f"{BLUE}Choice [1]: {RESET}").strip() or "1"

        if choice in protocol_options:
            break

        print(f"{YELLOW}[!]{RESET} Invalid choice. Enter 1, 2, or 3.\n")

    total_ports = end_port - start_port + 1

    print(f"\n{GREEN}{'═' * 50}{RESET}")
    print(f"  {BLUE}Target{RESET}          : {target.name}")
    print(f"  {BLUE}{target.version_label}{RESET}            : {target.ip}")
    print(f"  {BLUE}Port range{RESET}      : {start_port}-{end_port}")
    print(f"  {BLUE}Ports per protocol{RESET}: {total_ports}")
    print(f"{GREEN}{'═' * 50}{RESET}")

    for protocol in protocol_options[choice]:
        if not run_scan(target, start_port, end_port, protocol):
            print(f"{YELLOW}[*]{RESET} Scanner stopped.")
            return

    print(f"\n{GREEN}[*]{RESET} {YELLOW}CATINBLACKHAT{RESET} | Scan complete\n")


# ==========================================
# PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[*]{RESET} Program cancelled by user.")
