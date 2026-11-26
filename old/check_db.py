import sqlite3

connection = sqlite3.connect("labguard.db")

row = connection.execute(
    """
    SELECT sql
    FROM sqlite_master
    WHERE type = 'table'
      AND name = 'restrictions'
    """
).fetchone()

if row is None:
    print("The restrictions table does not exist yet.")
else:
    print(row[0])

connection.close()