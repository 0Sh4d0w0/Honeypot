#!/usr/bin/env python3
""" Generate *SIMULATED* Cowrie-style JSON logs to test the honeypot analysis.
"""

import argparse
import ipaddress
import json
import os
import random
import uuid
from datetime import datetime, timedelta, timezone

USERNAMES = [ "root", "admin", "test", "user", "debian", "pi", "oracle", "postgres", "ftpuser", "guest", "support", "git", "deploy"]

PASSWORDS = ["123456", "password", "admin", "root", "toor", "12345", "qwerty", "1234", "debian", "user", "test", "default", "0000"]

COMMANDS = []


