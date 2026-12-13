"""Print the backend data, to show that passwords are stored only as hashes."""
import sqlite3
conn = sqlite3.connect("users.db")
print("USERS")
for u, h, f, l in conn.execute("SELECT username,password_hash,failed_attempts,locked_until FROM users"):
    print(f"{u} | {h[:45]}... | failed={f} | locked_until={l}")
print("\nEVENTS (latest 10)")
for row in conn.execute("SELECT created_at,username,event FROM events ORDER BY id DESC LIMIT 10"):
    print(" | ".join(row))
