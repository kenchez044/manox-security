from flask import Flask, render_template, request, redirect, session, flash, make_response
from urllib.parse import quote
from werkzeug.security import check_password_hash, generate_password_hash
from database import get_db_connection
from decimal import Decimal, InvalidOperation
from io import BytesIO

import os
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer,
    Table, TableStyle, Image, HRFlowable
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT

app = Flask(__name__)

app.secret_key = os.getenv("MANOX_SECRET_KEY")
@app.route("/robots.txt")
def robots_txt():
    content = """User-agent: *
Allow: /

Disallow: /admin/

Sitemap: https://manox-security.onrender.com/sitemap.xml
"""
    response = make_response(content)
    response.headers["Content-Type"] = "text/plain"
    return response
@app.route("/google9e1ee3347d9be71c.html")
def google_verification():
    file_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "google9e1ee3347d9be71c.html"
    )

    with open(file_path, "r", encoding="utf-8") as file:
        return make_response(file.read())


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():
    return render_template("index.html")
@app.route("/sitemap.xml")
def sitemap():
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url>
        <loc>https://manox-security.onrender.com/</loc>
    </url>
</urlset>
"""
    response = make_response(xml)
    response.headers["Content-Type"] = "application/xml"
    return response


# ==========================================
# ADMIN LOGIN
# ==========================================

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():

    if request.method == "GET":

        if "admin_id" in session:
            return redirect("/admin/dashboard")

        return render_template("admin_login.html")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not username or not password:
        return "Please enter your username and password.", 400

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT admin_id, full_name, username,
                   password_hash, role, account_status
            FROM admin_users
            WHERE username = %s
            """,
            (username,)
        )

        admin = cursor.fetchone()

        # Record activity
        def log_activity(admin_id, action, description):

            cursor.execute(
                """
                INSERT INTO activity_logs
                (admin_id, action, description, ip_address)
                VALUES (%s, %s, %s, %s)
                """,
                (
                    admin_id,
                    action,
                    description,
                    request.remote_addr
                )
            )

            connection.commit()

        # Unknown administrator
        if admin is None:

            log_activity(
                None,
                "Failed Login",
                f"Failed login attempt for username: {username}"
            )

            return "Invalid username or password.", 401

        # Inactive administrator
        if admin["account_status"] != "Active":

            log_activity(
                admin["admin_id"],
                "Inactive Account Login",
                "Login attempted using an inactive administrator account."
            )

            return "Your administrator account is inactive.", 403

        # Incorrect password
        if not check_password_hash(admin["password_hash"], password):

            log_activity(
                admin["admin_id"],
                "Failed Login",
                "Incorrect administrator password."
            )

            return "Invalid username or password.", 401

        # Successful login
        session.clear()

        session["admin_id"] = admin["admin_id"]
        session["admin_name"] = admin["full_name"]
        session["admin_username"] = admin["username"]
        session["admin_role"] = admin["role"]

        log_activity(
            admin["admin_id"],
            "Successful Login",
            "Administrator logged into the system successfully."
        )

        return redirect("/admin/dashboard")

    except Exception as e:
        print("Admin login error:", e)

        if connection:
            connection.rollback()

        return "Unable to process login. Please try again.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

# ==========================================
# CLIENT MANAGEMENT
# ==========================================

@app.route("/admin/clients")
def admin_clients():

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT client_id,
                   full_name,
                   phone,
                   location,
                   created_at
            FROM clients
            ORDER BY client_id DESC
        """)

        clients = cursor.fetchall()

        return render_template(
            "clients.html",
            clients=clients
        )

    except Exception as e:
        print("Client management error:", e)
        return "Unable to load client records.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

# ==========================================
# DELETE CLIENT
# ==========================================

@app.route(
    "/admin/clients/delete/<int:client_id>",
    methods=["POST"]
)
def delete_client(client_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT booking_id
            FROM bookings
            WHERE client_id = %s
            LIMIT 1
            """,
            (client_id,)
        )

        if cursor.fetchone():
            flash(
                "This client cannot be deleted because they have existing bookings.",
                "error"
            )
        else:
            cursor.execute(
                """
                DELETE FROM clients
                WHERE client_id = %s
                """,
                (client_id,)
            )

            connection.commit()

            if cursor.rowcount == 0:
                flash("Client record not found.", "error")
            else:
                flash("Client deleted successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Client deletion error:", e)
        flash("Unable to delete this client.", "error")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/clients")


# ==========================================
# ADMIN DASHBOARD
# ==========================================

@app.route("/admin/dashboard")
def admin_dashboard():

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            "SELECT COUNT(*) AS total_clients FROM clients"
        )
        total_clients = cursor.fetchone()["total_clients"]

        cursor.execute(
            "SELECT COUNT(*) AS total_bookings FROM bookings"
        )
        total_bookings = cursor.fetchone()["total_bookings"]

        cursor.execute(
            """
            SELECT COUNT(*) AS pending_bookings
            FROM bookings
            WHERE status = 'Pending'
            """
        )
        pending_bookings = cursor.fetchone()["pending_bookings"]

        return render_template(
            "admin_dashboard.html",
            total_clients=total_clients,
            total_bookings=total_bookings,
            pending_bookings=pending_bookings
        )

    except Exception as e:
        print("Dashboard error:", e)
        return "Unable to load dashboard statistics.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# ADMINISTRATION
# ==========================================

@app.route("/admin/administration")
def admin_administration():

    if "admin_id" not in session:
        return redirect("/admin/login")

    return render_template("administration.html")


# ==========================================
# ADMIN PROFILE
# ==========================================

@app.route("/admin/profile", methods=["GET", "POST"])
def admin_profile():

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        if request.method == "POST":

            full_name = request.form.get("full_name", "").strip()
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip()

            if not full_name or not username or not email:
                flash("Please complete all profile fields.", "error")
                return redirect("/admin/profile")

            cursor.execute(
                """
                UPDATE admin_users
                SET full_name = %s,
                    username = %s,
                    email = %s
                WHERE admin_id = %s
                """,
                (
                    full_name,
                    username,
                    email,
                    session["admin_id"]
                )
            )

            connection.commit()

            session["admin_name"] = full_name
            session["admin_username"] = username

            flash("Your profile was updated successfully.", "success")

            return redirect("/admin/profile")

        cursor.execute(
            """
            SELECT admin_id, full_name, username,
                   email, role, created_at
            FROM admin_users
            WHERE admin_id = %s
            """,
            (session["admin_id"],)
        )

        admin = cursor.fetchone()

        if admin is None:
            session.clear()
            return redirect("/admin/login")

        return render_template(
            "admin_profile.html",
            admin=admin
        )

    except Exception as e:
        connection.rollback()
        print("Admin profile error:", e)

        if getattr(e, "errno", None) == 1062:
            flash("That username or email is already in use.", "error")
            return redirect("/admin/profile")

        return "Unable to process your profile. Please try again.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# CHANGE ADMIN PASSWORD
# ==========================================

@app.route("/admin/change-password", methods=["GET", "POST"])
def change_admin_password():

    if "admin_id" not in session:
        return redirect("/admin/login")

    if request.method == "POST":

        current_password = request.form.get(
            "current_password", ""
        )

        new_password = request.form.get(
            "new_password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not current_password or not new_password or not confirm_password:
            flash("Please complete all password fields.", "error")
            return redirect("/admin/change-password")

        if len(new_password) < 8:
            flash("Your new password must contain at least 8 characters.", "error")
            return redirect("/admin/change-password")

        if new_password != confirm_password:
            flash("The new passwords do not match.", "error")
            return redirect("/admin/change-password")

        if current_password == new_password:
            flash("Your new password must be different from your current password.", "error")
            return redirect("/admin/change-password")

        connection = get_db_connection()

        if connection is None:
            return "Database connection failed.", 503

        cursor = None

        try:
            cursor = connection.cursor(dictionary=True)

            cursor.execute(
                """
                SELECT password_hash
                FROM admin_users
                WHERE admin_id = %s
                """,
                (session["admin_id"],)
            )

            admin = cursor.fetchone()

            if admin is None:
                session.clear()
                return redirect("/admin/login")

            if not check_password_hash(
                admin["password_hash"],
                current_password
            ):
                flash("Your current password is incorrect.", "error")
                return redirect("/admin/change-password")

            new_password_hash = generate_password_hash(new_password)

            cursor.execute(
                """
                UPDATE admin_users
                SET password_hash = %s
                WHERE admin_id = %s
                """,
                (
                    new_password_hash,
                    session["admin_id"]
                )
            )

            connection.commit()

            flash("Your password has been changed successfully.", "success")
            return redirect("/admin/change-password")

        except Exception as e:
            connection.rollback()
            print("Password change error:", e)
            flash("Unable to change your password. Please try again.", "error")
            return redirect("/admin/change-password")

        finally:
            if cursor is not None:
                cursor.close()

            connection.close()

    return render_template("change_password.html")


# ==========================================
# ADMIN ACCOUNTS MANAGEMENT
# ==========================================

@app.route("/admin/accounts", methods=["GET", "POST"])
def admin_accounts():

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT role, account_status
            FROM admin_users
            WHERE admin_id = %s
            """,
            (session["admin_id"],)
        )

        current_admin = cursor.fetchone()

        if current_admin is None or current_admin["account_status"] != "Active":
            session.clear()
            return redirect("/admin/login")

        if current_admin["role"] != "Admin":
            return "Access denied. Only administrators can manage admin accounts.", 403

        if request.method == "POST":

            full_name = request.form.get("full_name", "").strip()
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "").strip()

            if not all([full_name, username, email, password, role]):
                flash("Please complete all administrator fields.", "error")
                return redirect("/admin/accounts")

            if len(password) < 8:
                flash("The password must contain at least 8 characters.", "error")
                return redirect("/admin/accounts")

            if role not in ["Admin", "Manager"]:
                flash("Please select a valid administrator role.", "error")
                return redirect("/admin/accounts")

            password_hash = generate_password_hash(password)

            cursor.execute(
                """
                INSERT INTO admin_users
                (full_name, username, email, password_hash, role, account_status)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    full_name,
                    username,
                    email,
                    password_hash,
                    role,
                    "Active"
                )
            )

            connection.commit()

            flash("Administrator account created successfully.", "success")
            return redirect("/admin/accounts")

        cursor.execute(
            """
            SELECT admin_id, full_name, username, email,
                   role, account_status, created_at
            FROM admin_users
            ORDER BY admin_id DESC
            """
        )

        admins = cursor.fetchall()

        return render_template(
            "admin_accounts.html",
            admins=admins
        )

    except Exception as e:
        connection.rollback()
        print("Admin accounts error:", e)

        if getattr(e, "errno", None) == 1062:
            flash("That username or email address is already registered.", "error")
            return redirect("/admin/accounts")

        flash("Unable to process administrator accounts. Please try again.", "error")
        return redirect("/admin/accounts")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# ACTIVATE / DEACTIVATE ADMIN ACCOUNTS
# ==========================================

def check_account_management_access(cursor):

    cursor.execute(
        """
        SELECT role, account_status
        FROM admin_users
        WHERE admin_id = %s
        """,
        (session["admin_id"],)
    )

    current_admin = cursor.fetchone()

    if (
        current_admin is None
        or current_admin["account_status"] != "Active"
    ):
        session.clear()
        return False

    return current_admin["role"] == "Admin"


@app.route(
    "/admin/accounts/deactivate/<int:admin_id>",
    methods=["POST"]
)
def deactivate_admin_account(admin_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    if admin_id == session["admin_id"]:
        flash("You cannot deactivate your own account.", "error")
        return redirect("/admin/accounts")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        if not check_account_management_access(cursor):
            return "Access denied.", 403

        cursor.execute(
            """
            SELECT admin_id, role, account_status
            FROM admin_users
            WHERE admin_id = %s
            """,
            (admin_id,)
        )

        target_admin = cursor.fetchone()

        if target_admin is None:
            flash("Administrator account not found.", "error")
            return redirect("/admin/accounts")

        if target_admin["account_status"] == "Inactive":
            flash("This account is already inactive.", "error")
            return redirect("/admin/accounts")

        if target_admin["role"] == "Admin":

            cursor.execute(
                """
                SELECT COUNT(*) AS active_admins
                FROM admin_users
                WHERE role = 'Admin'
                AND account_status = 'Active'
                """
            )

            active_admins = cursor.fetchone()["active_admins"]

            if active_admins <= 1:
                flash(
                    "You cannot deactivate the last active administrator.",
                    "error"
                )
                return redirect("/admin/accounts")

        cursor.execute(
            """
            UPDATE admin_users
            SET account_status = 'Inactive'
            WHERE admin_id = %s
            """,
            (admin_id,)
        )

        connection.commit()

        flash("Administrator account deactivated successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Account deactivation error:", e)
        flash("Unable to deactivate this account.", "error")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/accounts")


@app.route(
    "/admin/accounts/activate/<int:admin_id>",
    methods=["POST"]
)
def activate_admin_account(admin_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        if not check_account_management_access(cursor):
            return "Access denied.", 403

        cursor.execute(
            """
            SELECT admin_id, account_status
            FROM admin_users
            WHERE admin_id = %s
            """,
            (admin_id,)
        )

        target_admin = cursor.fetchone()

        if target_admin is None:
            flash("Administrator account not found.", "error")
            return redirect("/admin/accounts")

        if target_admin["account_status"] == "Active":
            flash("This account is already active.", "error")
            return redirect("/admin/accounts")

        cursor.execute(
            """
            UPDATE admin_users
            SET account_status = 'Active'
            WHERE admin_id = %s
            """,
            (admin_id,)
        )

        connection.commit()

        flash("Administrator account activated successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Account activation error:", e)
        flash("Unable to activate this account.", "error")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/accounts")


# ==========================================
# SYSTEM SETTINGS
# ==========================================

@app.route("/admin/system-settings", methods=["GET", "POST"])
def admin_system_settings():

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        if not check_account_management_access(cursor):
            return "Access denied. Only active administrators can manage system settings.", 403

        if request.method == "POST":

            setting_fields = [
                "company_name",
                "brand_name",
                "tagline",
                "primary_phone",
                "secondary_phone",
                "email",
                "physical_address"
            ]

            for setting_key in setting_fields:

                setting_value = request.form.get(
                    setting_key, ""
                ).strip()

                cursor.execute(
                    """
                    INSERT INTO system_settings
                    (setting_key, setting_value)
                    VALUES (%s, %s)
                    ON DUPLICATE KEY UPDATE
                    setting_value = VALUES(setting_value)
                    """,
                    (setting_key, setting_value)
                )

            connection.commit()

            flash("System settings updated successfully.", "success")

            return redirect("/admin/system-settings")

        cursor.execute(
            """
            SELECT setting_key, setting_value
            FROM system_settings
            """
        )

        rows = cursor.fetchall()

        settings = {
            row["setting_key"]: row["setting_value"]
            for row in rows
        }

        return render_template(
            "system_settings.html",
            settings=settings
        )

    except Exception as e:
        connection.rollback()
        print("System settings error:", e)

        flash("Unable to process system settings.", "error")

        return redirect("/admin/administration")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# REPORTS AND STATISTICS
# ==========================================

@app.route("/admin/reports")
def admin_reports():

    if "admin_id" not in session:
        return redirect("/admin/login")

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Total clients
    cursor.execute("SELECT COUNT(*) AS total FROM clients")
    total_clients = cursor.fetchone()["total"]

    # Total bookings
    cursor.execute("SELECT COUNT(*) AS total FROM bookings")
    total_bookings = cursor.fetchone()["total"]

    # Booking status counts
    cursor.execute("""
        SELECT
            SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END) AS pending,
            SUM(CASE WHEN status = 'Approved' THEN 1 ELSE 0 END) AS approved,
            SUM(CASE WHEN status = 'Rejected' THEN 1 ELSE 0 END) AS rejected
        FROM bookings
    """)
    booking_stats = cursor.fetchone()

    # Total security officers
    cursor.execute("SELECT COUNT(*) AS total FROM security_officers")
    total_officers = cursor.fetchone()["total"]

    # Total employees
    cursor.execute("SELECT COUNT(*) AS total FROM employees")
    total_employees = cursor.fetchone()["total"]

    # Total payments received
    cursor.execute("""
        SELECT COALESCE(SUM(amount), 0) AS total
        FROM payments
        WHERE payment_status = 'Paid'
    """)
    total_payments = cursor.fetchone()["total"]

    # Monthly booking summary
    cursor.execute("""
        SELECT
            DATE_FORMAT(booking_date, '%Y-%m') AS month,
            COUNT(*) AS total
        FROM bookings
        WHERE booking_date IS NOT NULL
        GROUP BY DATE_FORMAT(booking_date, '%Y-%m')
        ORDER BY month DESC
        LIMIT 12
    """)
    monthly_bookings = cursor.fetchall()

    # Monthly payment summary
    cursor.execute("""
        SELECT
            DATE_FORMAT(payment_date, '%Y-%m') AS month,
            COALESCE(SUM(amount), 0) AS total
        FROM payments
        WHERE payment_status = 'Paid'
        AND payment_date IS NOT NULL
        GROUP BY DATE_FORMAT(payment_date, '%Y-%m')
        ORDER BY month DESC
        LIMIT 12
    """)
    monthly_payments = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        "reports.html",
        total_clients=total_clients,
        total_bookings=total_bookings,
        pending_bookings=booking_stats["pending"] or 0,
        approved_bookings=booking_stats["approved"] or 0,
        rejected_bookings=booking_stats["rejected"] or 0,
        total_officers=total_officers,
        total_employees=total_employees,
        total_payments=total_payments,
        monthly_bookings=monthly_bookings,
        monthly_payments=monthly_payments
    )
@app.route("/admin/activity-logs")
def admin_activity_logs():

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                activity_logs.log_id,
                activity_logs.admin_id,
                COALESCE(
                    admin_users.full_name,
                    'Unknown Administrator'
                ) AS admin_name,
                activity_logs.action,
                activity_logs.description,
                activity_logs.ip_address,
                activity_logs.created_at
            FROM activity_logs
            LEFT JOIN admin_users
                ON activity_logs.admin_id = admin_users.admin_id
            ORDER BY activity_logs.created_at DESC
            LIMIT 200
        """)

        logs = cursor.fetchall()

        return render_template(
            "activity_logs.html",
            logs=logs
        )

    except Exception as e:
        print("Activity logs error:", e)
        return "Unable to load activity logs.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()
# ==========================================
# BOOKING MANAGEMENT
# ==========================================

@app.route("/admin/bookings")
def admin_bookings():

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                bookings.booking_id,
                clients.full_name,
                clients.phone,
                bookings.service_type,
                bookings.booking_location,
                bookings.requirements,
                bookings.booking_date,
                bookings.status
            FROM bookings
            INNER JOIN clients
                ON bookings.client_id = clients.client_id
            ORDER BY bookings.booking_id DESC
        """)

        bookings = cursor.fetchall()

        return render_template(
            "bookings.html",
            bookings=bookings
        )

    except Exception as e:
        print("Bookings management error:", e)
        return "Unable to load booking records.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()
# ==========================================
# DELETE BOOKING
# ==========================================

@app.route(
    "/admin/bookings/delete/<int:booking_id>",
    methods=["POST"]
)
def delete_booking(booking_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        # Check whether the booking has payment records
        cursor.execute(
            """
            SELECT payment_id
            FROM payments
            WHERE booking_id = %s
            LIMIT 1
            """,
            (booking_id,)
        )

        payment = cursor.fetchone()

        if payment:
            flash(
                "This booking cannot be deleted because it has associated payment records.",
                "error"
            )

        else:
            # Delete booking only if no payment records exist
            cursor.execute(
                """
                DELETE FROM bookings
                WHERE booking_id = %s
                """,
                (booking_id,)
            )

            connection.commit()

            if cursor.rowcount == 0:
                flash("Booking record not found.", "error")
            else:
                flash("Booking deleted successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Booking deletion error:", e)

        flash(
            "Unable to delete this booking. Please check the database.",
            "error"
        )

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/bookings")

# ==========================================
# PROFESSIONAL MANOX PDF REPORT
# ==========================================

@app.route("/admin/reports/pdf")
def export_reports_pdf():

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        # ==========================================
        # FETCH COMPANY STATISTICS
        # ==========================================

        cursor.execute("SELECT COUNT(*) AS total FROM clients")
        total_clients = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) AS total FROM bookings")
        total_bookings = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT
                SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END) AS pending,
                SUM(CASE WHEN status = 'Approved' THEN 1 ELSE 0 END) AS approved,
                SUM(CASE WHEN status = 'Rejected' THEN 1 ELSE 0 END) AS rejected
            FROM bookings
        """)
        booking_stats = cursor.fetchone()

        cursor.execute("SELECT COUNT(*) AS total FROM security_officers")
        total_officers = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) AS total FROM employees")
        total_employees = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COALESCE(SUM(amount), 0) AS total
            FROM payments
            WHERE payment_status = 'Paid'
        """)
        total_payments = cursor.fetchone()["total"]

        # ==========================================
        # MONTHLY BOOKING STATISTICS
        # ==========================================

        cursor.execute("""
            SELECT
                DATE_FORMAT(booking_date, '%Y-%m') AS month,
                COUNT(*) AS total
            FROM bookings
            WHERE booking_date IS NOT NULL
            GROUP BY DATE_FORMAT(booking_date, '%Y-%m')
            ORDER BY month DESC
            LIMIT 12
        """)
        monthly_bookings = cursor.fetchall()

        # ==========================================
        # MONTHLY PAYMENT STATISTICS
        # ==========================================

        cursor.execute("""
            SELECT
                DATE_FORMAT(payment_date, '%Y-%m') AS month,
                COALESCE(SUM(amount), 0) AS total
            FROM payments
            WHERE payment_status = 'Paid'
            AND payment_date IS NOT NULL
            GROUP BY DATE_FORMAT(payment_date, '%Y-%m')
            ORDER BY month DESC
            LIMIT 12
        """)
        monthly_payments = cursor.fetchall()

        # ==========================================
        # PDF DESIGN AND BRANDING
        # ==========================================

        navy = colors.HexColor("#071B3A")
        gold = colors.HexColor("#D4AF37")
        light_grey = colors.HexColor("#F2F4F7")
        dark_grey = colors.HexColor("#555555")

        pdf_buffer = BytesIO()

        document = SimpleDocTemplate(
            pdf_buffer,
            pagesize=A4,
            rightMargin=40,
            leftMargin=40,
            topMargin=35,
            bottomMargin=55
        )

        styles = getSampleStyleSheet()

        company_style = ParagraphStyle(
            "CompanyStyle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=17,
            leading=21,
            textColor=navy,
            alignment=TA_CENTER,
            spaceAfter=5
        )

        subtitle_style = ParagraphStyle(
            "SubtitleStyle",
            parent=styles["Normal"],
            fontSize=10,
            textColor=dark_grey,
            alignment=TA_CENTER,
            leading=15
        )

        heading_style = ParagraphStyle(
            "ReportHeading",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            textColor=navy,
            spaceBefore=12,
            spaceAfter=10
        )

        small_style = ParagraphStyle(
            "SmallStyle",
            parent=styles["Normal"],
            fontSize=8,
            textColor=dark_grey,
            alignment=TA_CENTER
        )

        story = []

        # ==========================================
        # COMPANY LOGO
        # ==========================================
        logo_path = os.path.join(
            app.root_path,
            "static",
            "images",
            "manox-logo.jpeg"
        )
        if os.path.exists(logo_path):

            logo = Image(
                logo_path,
                width=90,
                height=75,
                kind="proportional"
            )

            logo.hAlign = "CENTER"

            story.append(logo)
            story.append(Spacer(1, 8))

        # ==========================================
        # COMPANY IDENTITY
        # ==========================================

        story.append(Paragraph(
            "MANOX GLOBAL SECURITY SERVICES LIMITED",
            company_style
        ))

        story.append(Paragraph(
            "MANOX SECURITY",
            ParagraphStyle(
                "BrandStyle",
                parent=styles["Normal"],
                fontName="Helvetica-Bold",
                fontSize=13,
                textColor=gold,
                alignment=TA_CENTER
            )
        ))

        story.append(Paragraph(
            "Your Safety, Our Priority",
            subtitle_style
        ))

        story.append(Spacer(1, 12))

        story.append(HRFlowable(
            width="100%",
            thickness=2,
            color=gold
        ))

        story.append(Spacer(1, 15))

        story.append(Paragraph(
            "REPORTS AND STATISTICS",
            ParagraphStyle(
                "MainHeading",
                parent=styles["Heading1"],
                fontName="Helvetica-Bold",
                fontSize=17,
                textColor=navy,
                alignment=TA_CENTER
            )
        ))

        generated_date = datetime.now().strftime(
            "%d %B %Y, %I:%M %p"
        )

        story.append(Paragraph(
            f"Report Generated: {generated_date}",
            small_style
        ))

        story.append(Spacer(1, 20))

        # ==========================================
        # EXECUTIVE SUMMARY
        # ==========================================

        story.append(Paragraph(
            "1. COMPANY PERFORMANCE SUMMARY",
            heading_style
        ))

        summary_data = [
            ["REPORT ITEM", "TOTAL"],
            ["Total Clients", str(total_clients)],
            ["Total Bookings", str(total_bookings)],
            ["Pending Bookings", str(booking_stats["pending"] or 0)],
            ["Approved Bookings", str(booking_stats["approved"] or 0)],
            ["Rejected Bookings", str(booking_stats["rejected"] or 0)],
            ["Security Officers", str(total_officers)],
            ["Total Employees", str(total_employees)],
            [
                "Payments Received",
                f"KSh {float(total_payments):,.2f}"
            ]
        ]

        summary_table = Table(
            summary_data,
            colWidths=[340, 175],
            repeatRows=1
        )

        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, light_grey]),
            ("PADDING", (0, 0), (-1, -1), 9),
            ("ALIGN", (1, 0), (1, -1), "RIGHT"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE")
        ]))

        story.append(summary_table)

        # ==========================================
        # MONTHLY BOOKINGS
        # ==========================================

        story.append(Spacer(1, 20))

        story.append(Paragraph(
            "2. MONTHLY BOOKING PERFORMANCE",
            heading_style
        ))

        booking_data = [
            ["MONTH", "TOTAL BOOKINGS"]
        ]

        if monthly_bookings:
            for row in monthly_bookings:
                booking_data.append([
                    str(row["month"]),
                    str(row["total"])
                ])
        else:
            booking_data.append([
                "No booking records available",
                "-"
            ])

        booking_table = Table(
            booking_data,
            colWidths=[340, 175],
            repeatRows=1
        )

        booking_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, light_grey]),
            ("PADDING", (0, 0), (-1, -1), 9),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE")
        ]))

        story.append(booking_table)

        # ==========================================
        # MONTHLY PAYMENTS
        # ==========================================

        story.append(Spacer(1, 20))

        story.append(Paragraph(
            "3. MONTHLY FINANCIAL PERFORMANCE",
            heading_style
        ))

        payment_data = [
            ["MONTH", "PAYMENTS RECEIVED"]
        ]

        if monthly_payments:
            for row in monthly_payments:
                payment_data.append([
                    str(row["month"]),
                    f"KSh {float(row['total']):,.2f}"
                ])
        else:
            payment_data.append([
                "No payment records available",
                "-"
            ])

        payment_table = Table(
            payment_data,
            colWidths=[340, 175],
            repeatRows=1
        )

        payment_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, light_grey]),
            ("PADDING", (0, 0), (-1, -1), 9),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE")
        ]))

        story.append(payment_table)

        # ==========================================
        # PDF FOOTER AND PAGE NUMBERS
        # ==========================================

        def add_page_details(canvas, doc):

            canvas.saveState()

            page_width, page_height = A4

            canvas.setStrokeColor(gold)
            canvas.setLineWidth(1)

            canvas.line(
                40,
                42,
                page_width - 40,
                42
            )

            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(navy)

            canvas.drawString(
                40,
                28,
                "MANOX SECURITY | Your Safety, Our Priority"
            )

            canvas.drawRightString(
                page_width - 40,
                28,
                f"Page {doc.page}"
            )

            canvas.restoreState()

        # ==========================================
        # GENERATE PDF
        # ==========================================

        document.build(
            story,
            onFirstPage=add_page_details,
            onLaterPages=add_page_details
        )

        pdf_buffer.seek(0)

        response = make_response(pdf_buffer.getvalue())

        response.headers["Content-Type"] = "application/pdf"

        response.headers["Content-Disposition"] = (
            "attachment; filename=MANOX_SECURITY_PROFESSIONAL_REPORT.pdf"
        )

        return response

    except Exception as e:

        print("PDF export error:", e)

        return "Unable to generate the PDF report.", 500

    finally:

        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# UPDATE BOOKING STATUS
# ==========================================

@app.route(
    "/admin/bookings/update/<int:booking_id>",
    methods=["POST"]
)
def update_booking_status(booking_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    new_status = request.form.get("status", "").strip()

    allowed_statuses = [
        "Pending",
        "Approved",
        "Rejected",
        "Attended"
    ]

    if new_status not in allowed_statuses:
        return "Invalid booking status.", 400

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            UPDATE bookings
            SET status = %s
            WHERE booking_id = %s
            """,
            (new_status, booking_id)
        )

        connection.commit()

        if cursor.rowcount == 0:
            cursor.execute(
                """
                SELECT booking_id
                FROM bookings
                WHERE booking_id = %s
                """,
                (booking_id,)
            )

            if cursor.fetchone() is None:
                flash("Booking record not found.", "error")
            else:
                flash("Booking status is already up to date.", "success")
        else:
            flash(
                "Booking status updated successfully.",
                "success"
            )

        return redirect("/admin/bookings")

    except Exception as e:
        connection.rollback()
        print("Booking status update error:", e)

        flash("Unable to update booking status.", "error")

        return redirect("/admin/bookings")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# SECURITY OFFICERS MANAGEMENT
# ==========================================

@app.route("/admin/officers", methods=["GET", "POST"])
def admin_officers():

    if "admin_id" not in session:
        return redirect("/admin/login")

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        phone = request.form.get("phone", "").strip()
        national_id = request.form.get("national_id", "").strip()
        gender = request.form.get("gender", "").strip()

        if not all([full_name, phone, gender]):
            flash("Please complete all required officer details.", "error")
            return redirect("/admin/officers")

        if gender not in ["Male", "Female", "Other"]:
            flash("Invalid gender selection.", "error")
            return redirect("/admin/officers")

        connection = get_db_connection()

        if connection is None:
            return "Database connection failed.", 503

        cursor = None

        try:
            cursor = connection.cursor()

            cursor.execute(
                """
                INSERT INTO security_officers
                (full_name, phone, national_id, gender, assigned_status)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    full_name,
                    phone,
                    national_id or None,
                    gender,
                    "Available"
                )
            )

            connection.commit()

            flash("Security officer registered successfully.", "success")

        except Exception as e:
            connection.rollback()
            print("Officer registration error:", e)
            flash("Unable to register officer. Check the details and try again.", "error")

        finally:
            if cursor is not None:
                cursor.close()

            connection.close()

        return redirect("/admin/officers")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT officer_id, full_name, phone,
                   national_id, gender, assigned_status,
                   date_registered
            FROM security_officers
            ORDER BY officer_id DESC
            """
        )

        officers = cursor.fetchall()

        return render_template(
            "security_officers.html",
            officers=officers
        )

    except Exception as e:
        print("Officer management error:", e)
        return "Unable to load security officers.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# EDIT SECURITY OFFICER
# ==========================================

@app.route(
    "/admin/officers/update/<int:officer_id>",
    methods=["POST"]
)
def update_officer(officer_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    full_name = request.form.get("full_name", "").strip()
    phone = request.form.get("phone", "").strip()
    national_id = request.form.get("national_id", "").strip()
    gender = request.form.get("gender", "").strip()
    assigned_status = request.form.get("assigned_status", "").strip()

    if not all([full_name, phone, gender, assigned_status]):
        flash("Please complete all required fields.", "error")
        return redirect("/admin/officers")

    if gender not in ["Male", "Female", "Other"]:
        flash("Invalid gender selection.", "error")
        return redirect("/admin/officers")

    if assigned_status not in ["Available", "Assigned", "Unavailable"]:
        flash("Invalid officer status.", "error")
        return redirect("/admin/officers")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            UPDATE security_officers
            SET full_name = %s,
                phone = %s,
                national_id = %s,
                gender = %s,
                assigned_status = %s
            WHERE officer_id = %s
            """,
            (
                full_name,
                phone,
                national_id or None,
                gender,
                assigned_status,
                officer_id
            )
        )

        connection.commit()

        if cursor.rowcount == 0:
            flash("Officer not found or no details were changed.", "error")
        else:
            flash("Officer details updated successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Officer update error:", e)
        flash("Unable to update officer details.", "error")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/officers")


# ==========================================
# DELETE SECURITY OFFICER
# ==========================================

@app.route(
    "/admin/officers/delete/<int:officer_id>",
    methods=["POST"]
)
def delete_officer(officer_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            DELETE FROM security_officers
            WHERE officer_id = %s
            """,
            (officer_id,)
        )

        connection.commit()

        if cursor.rowcount == 0:
            flash("Officer record not found.", "error")
        else:
            flash("Officer deleted successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Officer deletion error:", e)
        flash(
            "Unable to delete this officer. The officer may have existing assignments.",
            "error"
        )

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/officers")


# ==========================================
# DEPARTMENTS MANAGEMENT
# ==========================================

@app.route("/admin/departments", methods=["GET", "POST"])
def admin_departments():

    if "admin_id" not in session:
        return redirect("/admin/login")

    if request.method == "POST":

        department_name = request.form.get(
            "department_name", ""
        ).strip()

        description = request.form.get(
            "description", ""
        ).strip()

        if not department_name:
            flash("Department name is required.", "error")
            return redirect("/admin/departments")

        connection = get_db_connection()

        if connection is None:
            return "Database connection failed.", 503

        cursor = None

        try:
            cursor = connection.cursor()

            cursor.execute(
                """
                INSERT INTO departments
                (department_name, description)
                VALUES (%s, %s)
                """,
                (department_name, description or None)
            )

            connection.commit()

            flash("Department registered successfully.", "success")

        except Exception as e:
            connection.rollback()
            print("Department registration error:", e)

            if getattr(e, "errno", None) == 1062:
                flash("A department with that name already exists.", "error")
            else:
                flash("Unable to register department.", "error")

        finally:
            if cursor is not None:
                cursor.close()

            connection.close()

        return redirect("/admin/departments")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT department_id, department_name,
                   description, date_created
            FROM departments
            ORDER BY department_id DESC
            """
        )

        departments = cursor.fetchall()

        return render_template(
            "departments.html",
            departments=departments
        )

    except Exception as e:
        print("Department management error:", e)
        return "Unable to load departments.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# EDIT DEPARTMENT
# ==========================================

@app.route(
    "/admin/departments/update/<int:department_id>",
    methods=["POST"]
)
def update_department(department_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    department_name = request.form.get(
        "department_name", ""
    ).strip()

    description = request.form.get(
        "description", ""
    ).strip()

    if not department_name:
        flash("Department name is required.", "error")
        return redirect("/admin/departments")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            UPDATE departments
            SET department_name = %s,
                description = %s
            WHERE department_id = %s
            """,
            (
                department_name,
                description or None,
                department_id
            )
        )

        connection.commit()

        if cursor.rowcount == 0:
            flash("Department not found or no changes were made.", "error")
        else:
            flash("Department updated successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Department update error:", e)

        if getattr(e, "errno", None) == 1062:
            flash("Another department already uses that name.", "error")
        else:
            flash("Unable to update department.", "error")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/departments")


# ==========================================
# DELETE DEPARTMENT
# ==========================================

@app.route(
    "/admin/departments/delete/<int:department_id>",
    methods=["POST"]
)
def delete_department(department_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            DELETE FROM departments
            WHERE department_id = %s
            """,
            (department_id,)
        )

        connection.commit()

        if cursor.rowcount == 0:
            flash("Department record not found.", "error")
        else:
            flash("Department deleted successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Department deletion error:", e)

        flash(
            "Unable to delete this department because employees may be assigned to it.",
            "error"
        )

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/departments")


# ==========================================
# EMPLOYEE MANAGEMENT
# ==========================================

@app.route("/admin/employees", methods=["GET", "POST"])
def admin_employees():

    if "admin_id" not in session:
        return redirect("/admin/login")

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        job_title = request.form.get("job_title", "").strip()
        department_id = request.form.get("department_id", "").strip()
        salary_input = request.form.get("salary", "").strip()
        employment_status = request.form.get(
            "employment_status", "Active"
        ).strip()
        date_employed = request.form.get("date_employed", "").strip()

        if not full_name or not phone:
            flash("Employee name and phone number are required.", "error")
            return redirect("/admin/employees")

        if employment_status not in ["Active", "Inactive", "On Leave"]:
            flash("Invalid employment status.", "error")
            return redirect("/admin/employees")

        try:
            salary = Decimal(salary_input) if salary_input else None

            if salary is not None and (
                not salary.is_finite() or salary < 0
            ):
                raise InvalidOperation

        except (InvalidOperation, ValueError):
            flash("Please enter a valid, non-negative salary.", "error")
            return redirect("/admin/employees")

        try:
            department_id = int(department_id) if department_id else None
        except ValueError:
            flash("Invalid department selection.", "error")
            return redirect("/admin/employees")

        connection = get_db_connection()

        if connection is None:
            return "Database connection failed.", 503

        cursor = None

        try:
            cursor = connection.cursor()

            cursor.execute(
                """
                INSERT INTO employees
                (
                    full_name,
                    phone,
                    email,
                    job_title,
                    department_id,
                    salary,
                    employment_status,
                    date_employed
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    full_name,
                    phone,
                    email or None,
                    job_title or None,
                    department_id,
                    salary,
                    employment_status,
                    date_employed or None
                )
            )

            connection.commit()

            flash("Employee registered successfully.", "success")

        except Exception as e:
            connection.rollback()
            print("Employee registration error:", e)
            flash(
                "Unable to register employee. Check the details and department selection.",
                "error"
            )

        finally:
            if cursor is not None:
                cursor.close()

            connection.close()

        return redirect("/admin/employees")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                employees.employee_id,
                employees.full_name,
                employees.phone,
                employees.email,
                employees.job_title,
                employees.department_id,
                departments.department_name,
                employees.salary,
                employees.employment_status,
                employees.date_employed
            FROM employees
            LEFT JOIN departments
                ON employees.department_id = departments.department_id
            ORDER BY employees.employee_id DESC
            """
        )

        employees = cursor.fetchall()

        cursor.execute(
            """
            SELECT department_id, department_name
            FROM departments
            ORDER BY department_name ASC
            """
        )

        departments = cursor.fetchall()

        return render_template(
            "employees.html",
            employees=employees,
            departments=departments
        )

    except Exception as e:
        print("Employee management error:", e)
        return "Unable to load employee records.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# EDIT EMPLOYEE
# ==========================================

@app.route(
    "/admin/employees/update/<int:employee_id>",
    methods=["POST"]
)
def update_employee(employee_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    full_name = request.form.get("full_name", "").strip()
    phone = request.form.get("phone", "").strip()
    email = request.form.get("email", "").strip()
    job_title = request.form.get("job_title", "").strip()
    department_id = request.form.get("department_id", "").strip()
    salary_input = request.form.get("salary", "").strip()
    employment_status = request.form.get(
        "employment_status", "Active"
    ).strip()
    date_employed = request.form.get("date_employed", "").strip()

    if not full_name or not phone:
        flash("Employee name and phone number are required.", "error")
        return redirect("/admin/employees")

    if employment_status not in ["Active", "Inactive", "On Leave"]:
        flash("Invalid employment status.", "error")
        return redirect("/admin/employees")

    try:
        salary = Decimal(salary_input) if salary_input else None

        if salary is not None and (
            not salary.is_finite() or salary < 0
        ):
            raise InvalidOperation

    except (InvalidOperation, ValueError):
        flash("Please enter a valid, non-negative salary.", "error")
        return redirect("/admin/employees")

    try:
        department_id = int(department_id) if department_id else None
    except ValueError:
        flash("Invalid department selection.", "error")
        return redirect("/admin/employees")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            UPDATE employees
            SET
                full_name = %s,
                phone = %s,
                email = %s,
                job_title = %s,
                department_id = %s,
                salary = %s,
                employment_status = %s,
                date_employed = %s
            WHERE employee_id = %s
            """,
            (
                full_name,
                phone,
                email or None,
                job_title or None,
                department_id,
                salary,
                employment_status,
                date_employed or None,
                employee_id
            )
        )

        connection.commit()

        if cursor.rowcount == 0:
            flash("Employee not found or no details were changed.", "error")
        else:
            flash("Employee details updated successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Employee update error:", e)
        flash(
            "Unable to update employee details. Check the department selection.",
            "error"
        )

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/employees")


# ==========================================
# DELETE EMPLOYEE
# ==========================================

@app.route(
    "/admin/employees/delete/<int:employee_id>",
    methods=["POST"]
)
def delete_employee(employee_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            DELETE FROM employees
            WHERE employee_id = %s
            """,
            (employee_id,)
        )

        connection.commit()

        if cursor.rowcount == 0:
            flash("Employee record not found.", "error")
        else:
            flash("Employee deleted successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Employee deletion error:", e)
        flash("Unable to delete employee record.", "error")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/employees")


# ==========================================
# PAYMENTS MANAGEMENT
# ==========================================

@app.route("/admin/payments", methods=["GET", "POST"])
def admin_payments():

    if "admin_id" not in session:
        return redirect("/admin/login")

    allowed_methods = [
        "M-Pesa",
        "Cash",
        "Bank Transfer",
        "Other"
    ]

    allowed_statuses = [
        "Pending",
        "Paid",
        "Failed"
    ]

    if request.method == "POST":

        booking_id = request.form.get("booking_id", "").strip()
        amount_input = request.form.get("amount", "").strip()
        payment_method = request.form.get("payment_method", "").strip()
        payment_status = request.form.get("payment_status", "Pending").strip()
        transaction_reference = request.form.get(
            "transaction_reference", ""
        ).strip()

        try:
            booking_id = int(booking_id)

            if booking_id <= 0:
                raise ValueError

        except ValueError:
            flash("Please select a valid booking.", "error")
            return redirect("/admin/payments")

        try:
            amount = Decimal(amount_input)

            if not amount.is_finite() or amount <= 0:
                raise InvalidOperation

        except (InvalidOperation, ValueError):
            flash("Please enter a valid payment amount greater than zero.", "error")
            return redirect("/admin/payments")

        if payment_method not in allowed_methods:
            flash("Please select a valid payment method.", "error")
            return redirect("/admin/payments")

        if payment_status not in allowed_statuses:
            flash("Please select a valid payment status.", "error")
            return redirect("/admin/payments")

        connection = get_db_connection()

        if connection is None:
            return "Database connection failed.", 503

        cursor = None

        try:
            cursor = connection.cursor()

            cursor.execute(
                """
                INSERT INTO payments
                (
                    booking_id,
                    amount,
                    payment_method,
                    payment_status,
                    transaction_reference
                )
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    booking_id,
                    amount,
                    payment_method,
                    payment_status,
                    transaction_reference or None
                )
            )

            connection.commit()

            flash("Payment recorded successfully.", "success")

        except Exception as e:
            connection.rollback()
            print("Payment registration error:", e)
            flash(
                "Unable to record payment. Check that the selected booking exists.",
                "error"
            )

        finally:
            if cursor is not None:
                cursor.close()

            connection.close()

        return redirect("/admin/payments")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                payments.payment_id,
                payments.booking_id,
                payments.amount,
                payments.payment_method,
                payments.payment_status,
                payments.transaction_reference,
                payments.payment_date,
                clients.full_name,
                bookings.service_type,
                bookings.booking_location
            FROM payments
            INNER JOIN bookings
                ON payments.booking_id = bookings.booking_id
            INNER JOIN clients
                ON bookings.client_id = clients.client_id
            ORDER BY payments.payment_id DESC
            """
        )

        payments = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                bookings.booking_id,
                clients.full_name,
                bookings.service_type,
                bookings.booking_location
            FROM bookings
            INNER JOIN clients
                ON bookings.client_id = clients.client_id
            ORDER BY bookings.booking_id DESC
            """
        )

        bookings = cursor.fetchall()

        return render_template(
            "payments.html",
            payments=payments,
            bookings=bookings,
            payment_methods=allowed_methods,
            payment_statuses=allowed_statuses
        )

    except Exception as e:
        print("Payment management error:", e)
        return "Unable to load payment records.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# EDIT PAYMENT
# ==========================================

@app.route(
    "/admin/payments/update/<int:payment_id>",
    methods=["POST"]
)
def update_payment(payment_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    booking_id = request.form.get("booking_id", "").strip()
    amount_input = request.form.get("amount", "").strip()
    payment_method = request.form.get("payment_method", "").strip()
    payment_status = request.form.get("payment_status", "").strip()
    transaction_reference = request.form.get(
        "transaction_reference", ""
    ).strip()

    allowed_methods = [
        "M-Pesa",
        "Cash",
        "Bank Transfer",
        "Other"
    ]

    allowed_statuses = [
        "Pending",
        "Paid",
        "Failed"
    ]

    try:
        booking_id = int(booking_id)

        if booking_id <= 0:
            raise ValueError

    except ValueError:
        flash("Please select a valid booking.", "error")
        return redirect("/admin/payments")

    try:
        amount = Decimal(amount_input)

        if not amount.is_finite() or amount <= 0:
            raise InvalidOperation

    except (InvalidOperation, ValueError):
        flash("Please enter a valid payment amount greater than zero.", "error")
        return redirect("/admin/payments")

    if payment_method not in allowed_methods:
        flash("Invalid payment method.", "error")
        return redirect("/admin/payments")

    if payment_status not in allowed_statuses:
        flash("Invalid payment status.", "error")
        return redirect("/admin/payments")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            UPDATE payments
            SET
                booking_id = %s,
                amount = %s,
                payment_method = %s,
                payment_status = %s,
                transaction_reference = %s
            WHERE payment_id = %s
            """,
            (
                booking_id,
                amount,
                payment_method,
                payment_status,
                transaction_reference or None,
                payment_id
            )
        )

        connection.commit()

        if cursor.rowcount == 0:
            flash("Payment not found or no details were changed.", "error")
        else:
            flash("Payment details updated successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Payment update error:", e)
        flash(
            "Unable to update payment. Check the selected booking.",
            "error"
        )

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/payments")


# ==========================================
# DELETE PAYMENT
# ==========================================

@app.route(
    "/admin/payments/delete/<int:payment_id>",
    methods=["POST"]
)
def delete_payment(payment_id):

    if "admin_id" not in session:
        return redirect("/admin/login")

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            DELETE FROM payments
            WHERE payment_id = %s
            """,
            (payment_id,)
        )

        connection.commit()

        if cursor.rowcount == 0:
            flash("Payment record not found.", "error")
        else:
            flash("Payment deleted successfully.", "success")

    except Exception as e:
        connection.rollback()
        print("Payment deletion error:", e)
        flash("Unable to delete payment record.", "error")

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    return redirect("/admin/payments")


# ==========================================
# ADMIN LOGOUT
# ==========================================

@app.route("/admin/logout")
def admin_logout():

    admin_id = session.get("admin_id")
    admin_name = session.get("admin_name", "Administrator")

    connection = get_db_connection()

    if connection is not None:

        cursor = None

        try:
            cursor = connection.cursor()

            if admin_id is not None:
                cursor.execute(
                    """
                    INSERT INTO activity_logs
                    (admin_id, action, description, ip_address)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (
                        admin_id,
                        "Logout",
                        f"{admin_name} logged out of the system.",
                        request.remote_addr
                    )
                )

                connection.commit()

        except Exception as e:
            print("Logout activity logging error:", e)

            connection.rollback()

        finally:
            if cursor is not None:
                cursor.close()

            connection.close()

    session.clear()

    return redirect("/admin/login")


# ==========================================
# CLIENT BOOKING SYSTEM
# ==========================================

@app.route("/book", methods=["POST"])
def book():

    full_name = request.form.get("name", "").strip()
    phone = request.form.get("phone", "").strip()
    service_type = request.form.get("service", "").strip()
    location = request.form.get("location", "").strip()
    requirements = request.form.get("requirements", "").strip()
    destination = request.form.get("destination", "")

    if not all([full_name, phone, service_type, location]):
        return "Please complete all required fields.", 400

    allowed_numbers = [
        "254743120434",
        "254796024682"
    ]

    if destination not in allowed_numbers:
        return "Invalid WhatsApp contact selected.", 400

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed. Please try again.", 503

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO clients
            (full_name, phone, location)
            VALUES (%s, %s, %s)
            """,
            (full_name, phone, location)
        )

        client_id = cursor.lastrowid

        cursor.execute(
            """
            INSERT INTO bookings
            (client_id, service_type, booking_location, requirements)
            VALUES (%s, %s, %s, %s)
            """,
            (client_id, service_type, location, requirements)
        )

        connection.commit()

        enquiry = (
            "MANOX SECURITY ENQUIRY\n\n"
            f"Name: {full_name}\n"
            f"Phone: {phone}\n"
            f"Service: {service_type}\n"
            f"Location: {location}\n"
            f"Additional Requirements: {requirements or 'None'}"
        )

        whatsapp_url = (
            f"https://wa.me/{destination}?text={quote(enquiry)}"
        )

        return redirect(whatsapp_url)

    except Exception as e:
        connection.rollback()
        print("Booking error:", e)
        return "Unable to process your enquiry. Please try again.", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":
    app.run(debug=True)