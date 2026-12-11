import os
import mysql.connector
from mysql.connector import Error


def get_db_connection():
    try:
        db_host = os.getenv("MANOX_DB_HOST", "localhost").strip()

        config = {
            "host": db_host,
            "user": os.getenv("MANOX_DB_USER", "manox_app").strip(),
            "password": os.getenv("MANOX_DB_PASSWORD"),
            "database": os.getenv("MANOX_DB_NAME", "manox_security").strip(),
            "port": int(os.getenv("MANOX_DB_PORT", "3306"))
        }

        # Enable verified SSL for TiDB Cloud.
        if db_host not in ("localhost", "127.0.0.1"):
            ssl_ca = os.getenv(
                "MANOX_DB_SSL_CA",
                os.path.join(
                    os.path.dirname(os.path.abspath(__file__)),
                    "certs",
                    "isrgrootx1.pem"
                )
            )

            config.update({
                "ssl_ca": ssl_ca,
                "ssl_verify_cert": True,
                "ssl_verify_identity": True
            })

        connection = mysql.connector.connect(**config)

        return connection

    except Error as e:
        print("MySQL connection error:", e)
        return None