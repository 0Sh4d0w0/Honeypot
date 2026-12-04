# Honeypot

Building a small, incremental honeypot project. It will be a low-interaction SSH/Telnet honeypot in an isolated VM (debian).
The idea is to simulate and collect attacker activity and analyze it with Python (and document the results).
It will start small but the design is intentionally modular so it can be upgrade later.

## Goals

* Deploy a working honeypot and use it to collect meaningful data;
* Capture and log connection attempts, credential tried and commands executed;
* Analyze the data;

### Progress

* v0.0:

Right now I have the debian VM is all set up to work as the honeypot but first I wanted to see how honeypots actually worked. To do this I implemented a script to work as an honeypot (honeypot.py) and another one to simulate attacks on different ports (honeypot_simulator.py).

* v1.0:

Both scripts are working;
You can now simulate a honeypot and simulate attacks to it;

* v1.1:

Added a script to read the .json files and create a .md file with the analyzed data from the attacks;
I can now run the honeypot.py script in the Debian VM and start attacking it from another machine by running the honeypot_simulator.py

* v1.2:

Built a menu.py script so the user can choose what type of an attack he wants to simulate;

### Whats next

The next step is to implement real fake SSH using Paramiko so I can capture usernames, passwords, client versions and commands;
Also a fake Http admin login page to record whats submitted;

Later I plan to use an old router to implement traffic scanning and compare it with the analyzed data;
