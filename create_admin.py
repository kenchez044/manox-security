from database import get_db_connection
from werkzeug.security import generate_password_hash


print("\n===== MANOX SECURITY ADMIN ACCOUNT =====\n")

# Collect administrator details
full_name = input("Administrator Full Name: ").strip()
username = input("Choose Admin Username: ").strip()
email = input("Administrator Email: ").strip()

# Collect password
password = input("Create Admin Password: ").strip()
confirm_password = input("Confirm Admin Password: ").strip()

# Validate information
if not all([full_name, username, email, password]):
    print("\nAll fields are required.")
    exit()

if password != confirm_password:
    print("\nPasswords do not match.")
    exit()

if len(password) < 8:
    print("\nPassword must contain at least 8 characters.")
    exit()

# Securely hash the password
password_hash = generate_password_hash(password)

# Connect to database
connection = get_db_connection()

if connection is None:
    print("\nDatabase connection failed.")
    exit()

cursor = connection.cursor()

try:
    cursor.execute(
        """
        INSERT INTO admin_users
        (full_name, username, email, password_hash, role)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (full_name, username, email, password_hash, "Admin")
    )

    connection.commit()

    print("\n========================================")
    print("ADMIN ACCOUNT CREATED SUCCESSFULLY!")
    print("========================================")
    print("Administrator:", full_name)
    print("Username:", username)
    print("Email:", email)
    print("Role: Admin")
    print("========================================")

except Exception as e:
    connection.rollback()
    print("\nError creating administrator:", e)

finally:
    cursor.close()
    connection.close()