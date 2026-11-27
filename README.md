# Honeypot

Building a small, incremental honeypot project. It will be a low-interaction SSH/Telnet honeypot in an isolated VM (debian).
The idea is to simulate and collect attacker activity and analyze it with Python (and document the results).
It will start small but the design is intentionally modular so it can be upgrade later.

## Goals

* Deploy a working honeypot and use it to collect meaningful data;
* Capture and log connection attempts, credential tried and commands executed;
* Analyze the data;

### Progress

Right now I have the debian VM is all set up to work as the honeypot but first I wanted to see how honeypots actually worked. To do this I implemented a script to work as an honeypot (honeypot.py) and another one to simulate attacks on different ports (honeypot_simulator.py).

### Whats next

Finishing the Pyhton setup so it can retrieve and analyze the simulated data.
Then change the setup to work on the VM and accepts connections from my machine to test if its really working.

