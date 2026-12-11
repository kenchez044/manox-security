import os
import mysql.connector
from mysql.connector import Error


def get_db_connection():
    try:
        connection = mysql.connector.connect(
            host=os.getenv("MANOX_DB_HOST", "localhost"),
            user=os.getenv("MANOX_DB_USER", "manox_app"),
            password=os.getenv("MANOX_DB_PASSWORD"),
            database=os.getenv("MANOX_DB_NAME", "manox_security"),
            port=int(os.getenv("MANOX_DB_PORT", "3306"))
        )

        return connection

    except Error as e:
        print("MySQL connection error:", e)
        return None