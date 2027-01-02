"""Indexed point lookups with a hot in-memory database."""
import os
import sqlite3
import time

db = sqlite3.connect(":memory:")
db.execute("create table items (id integer primary key, price integer)")
db.executemany("insert into items values (?,?)", ((i, i * 2) for i in range(10000)))
db.commit()
query = "select price from items where id = ?"
db.execute(query, (0,)).fetchone()
start = time.perf_counter_ns()
total = sum(db.execute(query, (i % 10000,)).fetchone()[0] for i in range(50000))
elapsed = time.perf_counter_ns() - start
if total != 499950000:
    raise ValueError(total)
os.write(1, f"{total} {elapsed}\n".encode())
