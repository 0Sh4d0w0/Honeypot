# Honeypot

Building a small, incremental honeypot project. It will be a low-interaction SSH/Telnet honeypot in an isolated VM (debian).
The idea is to simulate and collect attacker activity and analyze it with Python (and document the results).
It will start small but the design is intentionally modular so it can be upgrade later.

## Goals

* Deploy a working honeypot and use it to collect meaningful data;
* Capture and log connection attempts, credential tried and commands executed;
* Analyze the data;


