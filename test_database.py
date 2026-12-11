from database import get_db_connection

connection = get_db_connection()

if connection and connection.is_connected():
    print("SUCCESS! Connected to MANOX SECURITY database.")

    print("Database:", connection.database)

    connection.close()
else:
    print("Connection failed. Check your database settings.")