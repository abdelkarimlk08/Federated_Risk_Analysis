from database import connect_database
connection = connect_database()
if connection:
    print("connection test seccessful ")
    connection.close()





