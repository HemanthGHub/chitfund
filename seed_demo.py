"""Adds 10 fictional sample members to the database. Run:  python seed_demo.py
Safe to run more than once (it will not add them twice)."""
from app import seed_demo

print("Added 10 sample members." if seed_demo(force=True) else "Sample members already exist - nothing added.")
