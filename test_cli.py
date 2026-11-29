from cli import Traffic

block = lambda tx: [f"Transaction ID: {tx}", "Function code: 3", "Address: 0", "Count: 4"]
t = Traffic()
redirect = ["⚠️  Redirecting to Honeypot due to Excessive polling."]
for line in ["Client Connected: x", *block(1), *block(2), *redirect, *block(2), *block(3)]:
    t.feed(line)
assert [(r["tx"], r["route"]) for r in t.rows] == [("1", "REAL"), ("2", "HONEYPOT"), ("3", "HONEYPOT")]
assert t.rows[1]["reason"] == "Excessive polling"
t.feed("Client Connected: y")
for line in block(4):
    t.feed(line)
assert t.rows[-1]["route"] == "REAL"
print("ok")
