username = input("User: ")
cursor.execute("SELECT * FROM users WHERE name='" + username + "'")
