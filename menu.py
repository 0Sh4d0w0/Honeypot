import socket
import sys

from honeypot_simulator import HoneypotSimulator

MENU = """
=== Honeypot Attack Simulator === 
target: {target}    intensity: {intensity}

1. Port scan
2. Brute force FTP (21)
3. Brute force SSH (22)
4. HTTP requests (80)
5. Continuous random attack simulation
6. Manual connection
7. Change target IP
8. Change intensity
0. Quit

Press Ctrl+C at any time to stop a running attack!"""

def ask_option(question, default):
    answer = input(f"{question} [{default}]: ").strip()

    if not answer:
        return default

    if answer.isdecimal() and int(answer) > 0:
        return int(answer)
    print(f"[-] Invalid option, using {default}")
    return default

def show_reply(sock):
    """ Print what the honeypot sends. Return False if it closed the connection """
    try:
        reply = sock.recv(1024)
    except socket.timeout:
        print("[-] No response")
        return True
    if not reply:
        print("[-] Connection closed by the server")
        return False
    print(f"[+] {reply.decode('utf-8', 'ignore').strip()!r}")
    return True

def manual_connection(target):
    port = ask_option("Port", 21)
    with socket.crete_connection((target, port), timeout=3) as sock:
        print("[*] Connected. Empty line to disconnect.")
        is_open = show_reply(sock)

        while is_open:
            message = input("> ")
            if not message:
                break
            sock.sendall((message + "\r\n").encode())
            is_open = show_reply(sock)

def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    intensity = "medium"

    while True:
        print(MENU.format(target=target, intensity=intensity))
        try:
            choice = input("Option: ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break

        simulator = HoneypotSimulator(target, intensity)

        try:
            if choice == "0":
                break
            elif choice == "1":
                simulator.simulate_port_scan()
            elif choice == "2":
                simulator.simulate_brute_force(21)
            elif choice == "3":
                simulator.simulate_brute_force(22)
            elif choice == "4":
                simulator.simulate_connection(80)
            elif choice == "5":
                simulator.run_continuous_simulation(ask_number("Duration in seconds", 60))
            elif choice == "6":
                manual_connection(target)
            elif choice == "7":
                target = input("New IP: ").strip() or target
            elif choice == "8":
                intensity = input("[ low / medium / high ] : ").strip().lower()
                
                if new in simulator.intensity_settings:
                    intensity = new
                else:
                    print("[-] Unknown intensity")
            else:
                print("[-] Unknown option")
        
        except KeyboardInterrupt:
            print("\n[*] Stopped")
        except (OSError, EOFError) as e:
            print(f"[-] Error: {e}")

if __name__ == "__main__":
    main()



