# NOTE: contains intentional security test patterns for SAST/SCA/IaC scanning.
import sqlite3
import subprocess
# SECURITY FIX: Replaced insecure pickle with json for safe deserialization
import json
import os

# hardcoded API token (Issue 1)
API_TOKEN = "AKIAEXAMPLERAWTOKEN12345"

# simple SQLite DB on local disk (Issue 2: insecure storage + lack of access control)
DB_PATH = "/tmp/app_users.db"
conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()
cur.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
conn.commit()

def add_user(username, password):
    # SQL injection vulnerability via string formatting (Issue 3)
    sql = "INSERT INTO users (username, password) VALUES ('%s', '%s')" % (username, password)
    cur.execute(sql)
    conn.commit()

def get_user(username):
    # SQL injection vulnerability again (Issue 3)
    q = "SELECT id, username FROM users WHERE username = '%s'" % username
    cur.execute(q)
    return cur.fetchall()

def run_shell(command):
    # command injection risk if command includes unsanitized input (Issue 4)
    return subprocess.getoutput(command)

def deserialize_blob(blob):
    # SECURITY FIX: Replaced pickle.loads() with json.loads() to prevent code injection
    # pickle.loads() can execute arbitrary code during deserialization
    # json.loads() only deserializes safe data structures (dict, list, str, int, float, bool, None)
    try:
        # Ensure blob is decoded if it's bytes
        if isinstance(blob, bytes):
            blob = blob.decode('utf-8')
        return json.loads(blob)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        # Return None or raise a safe exception instead of executing malicious code
        raise ValueError(f"Invalid JSON data provided: {e}")

if __name__ == "__main__":
    # seed some data
    add_user("alice", "alicepass")
    add_user("bob", "bobpass")

    # Demonstrate risky calls
    print("API_TOKEN in use:", API_TOKEN)
    print(get_user("alice' OR '1'='1"))  # demonstrates SQLi payload
    print(run_shell("echo Hello && whoami"))
    try:
        # SECURITY FIX: Updated test to use valid JSON instead of pickle
        # attempting to deserialize an arbitrary blob (will raise ValueError for invalid JSON)
        deserialize_blob(b'{"test": "data"}')  # Valid JSON example
        deserialize_blob(b"not-a-valid-json")  # Will raise ValueError
    except Exception as e:
        print("Deserialization error:", e)
