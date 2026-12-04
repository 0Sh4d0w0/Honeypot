import socket
import sys
import datetime
import time
import json
import threading
from pathlib import Path

# Logging dir
LOG_DIR = Path("./data/real/honeypot_logs")
LOG_DIR.mkdir(parents=True, exist_ok=True)

class Honeypot:
    def __init__(self, bind_ip="0.0.0.0", ports=None):
        self.bind_ip = bind_ip
        self.ports = ports or [21, 22, 80, 443]     # Default ports to monitor
        self.active_connections = {}
        self.log_file = LOG_DIR / f"honeypot_{datetime.datetime.now().strftime('%Y%m%d')}.json"
        
        self.stop_event = threading.Event()
        self.servers = []
    
    def log_activity(self, port, remote_ip, data):
        """ Log sus activity with timestamp and details """
        activity = {
                "timestamp": datetime.datetime.now().isoformat(),
                "remote_ip": remote_ip,
                "port": port,
                "data": data.decode('utf-8', errors='ignore')
        }

        with open(self.log_file, 'a') as f:
            json.dump(activity, f)
            f.write('\n')

    def handle_connection(self, client_socket, remote_ip, port):
        """ Handle individual connections and emulate services """
        service_banners = {
            21: "220 FTP server ready\r\n",
            22: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1\r\n",
            80: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\n\r\n",
            443: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 \r\n\r\n"
            }
    
        try:
            client_socket.settimeout(120)
            self.log_activity(port, remote_ip, b"") # Log the connection itself not just the attack

            if port in service_banners:
                client_socket.send(service_banners[port].encode())

            # Receive data from attacker
            while True:
                data = client_socket.recv(1024)
                if not data:
                    break

                self.log_activity(port, remote_ip, data)

            # Send fake response
                client_socket.send(b"Command not recognized.\r\n")

        except Exception as e:
            print(f"Error handling connection: {e}")
        finally:
            client_socket.close()

    def start_listener(self, port):
        """ Start a listener on a specified port """
        try:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((self.bind_ip, port))
            server.listen(5)
            server.settimeout(1.0)

            self.servers.append(server)

            print(f"[*] Listening on {self.bind_ip}:{port}")

            while not self.stop_event.is_set():
                try:
                    client, addr = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                print(f"[*] Accepted connection from {addr[0]}:{addr[1]}")
                threading.Thread(
                        target = self.handle_connection,
                        args=(client, addr[0], port),
                        daemon=True
                ).start()

        except Exception as e:
            print(f"Error starting listener on port {port}: {e}")
        finally:
            server.close()

def wait_to_quit(stop_event):
    """ Set the stop event when 'Enter' is pressed"""
    try:
        input()
        stop_event.set()
    except EOFError:
        pass

def main():
    honeypot = Honeypot()
    
    listeners = []

    # Start listening for each port in separate threads
    for port in honeypot.ports:
        listener_thread = threading.Thread(
                target = honeypot.start_listener,
                args = (port,)
        )
        listener_thread.daemon = True
        listener_thread.start()
        listeners.append(listener_thread)

    threading.Thread(target=wait_to_quit, args=(honeypot.stop_event,), daemon = True).start()
    print("[*] Press 'Enter' to stop")

    try:
        # keep main thread alive until asked to stop
        while not honeypot.stop_event.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass

    print("\n[*] Shutting down honeypot ...")
    honeypot.stop_event.set()
    for listener_thread in listeners:
        listener_thread.join(timeout=2)

if __name__ == "__main__":
    main()
