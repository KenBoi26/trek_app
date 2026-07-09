from flask import Flask, render_template, request, redirect, url_for, session, flash
from database import init_db, get_db_connection, hash_password
import sqlite3

# Initialize Flask application
app = Flask(__name__)

# Secret key for sessions and flashing messages
app.secret_key = 'trekapp_secret_key_for_development'

# Initialize the SQLite database tables when the app runs
init_db()

@app.route('/')
def home():
    """
    Home page route.
    Renders the base layout template with welcome content.
    """
    return render_template('base.html')

# ==========================================
# STAFF REGISTRATION
# ==========================================
@app.route('/register/staff', methods=['GET', 'POST'])
def register_staff():
    """
    Staff Registration Route.
    GET: Renders the staff registration form.
    POST: Processes registration, inserts staff into DB with 'pending' status.
    """
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        # Basic validation
        if not name or not email or not password:
            flash("All fields are required.", "danger")
            return render_template('register_staff.html')

        pwd_hash = hash_password(password)
        conn = get_db_connection()
        cursor = conn.cursor()

        try:
            # Insert staff into database with default status 'pending'
            cursor.execute(
                "INSERT INTO staff (name, email, password_hash, status) VALUES (?, ?, ?, 'pending')",
                (name, email, pwd_hash)
            )
            conn.commit()
            flash("Application submitted. Staff account is pending administrator approval.", "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            # Handles UNIQUE constraint violation for email
            flash("Email address is already registered.", "danger")
        finally:
            conn.close()

    return render_template('register_staff.html')

# ==========================================
# USER REGISTRATION
# ==========================================
@app.route('/register/user', methods=['GET', 'POST'])
def register_user():
    """
    User/Explorer Registration Route.
    GET: Renders the user registration form.
    POST: Processes registration, inserts user into DB with 'active' status.
    """
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        # Basic validation
        if not name or not email or not password:
            flash("All fields are required.", "danger")
            return render_template('register_user.html')

        pwd_hash = hash_password(password)
        conn = get_db_connection()
        cursor = conn.cursor()

        try:
            # Insert user into database with default status 'active'
            cursor.execute(
                "INSERT INTO users (name, email, password_hash, status) VALUES (?, ?, ?, 'active')",
                (name, email, pwd_hash)
            )
            conn.commit()
            flash("Registration successful! Please sign in to continue.", "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            # Handles UNIQUE constraint violation for email
            flash("Email address is already registered.", "danger")
        finally:
            conn.close()

    return render_template('register_user.html')

# ==========================================
# USER / STAFF / ADMIN LOGIN
# ==========================================
@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Unified Login Route.
    GET: Renders the login form.
    POST: Authenticates credentials across different tables based on selected role.
    """
    if request.method == 'POST':
        role = request.form.get('role')
        email_username = request.form.get('email_username', '').strip()
        password = request.form.get('password', '')

        if not role or not email_username or not password:
            flash("All fields are required.", "danger")
            return render_template('login.html')

        pwd_hash = hash_password(password)
        conn = get_db_connection()
        cursor = conn.cursor()

        # ----------------------------------
        # ADMIN LOGIN
        # ----------------------------------
        if role == 'admin':
            cursor.execute("SELECT * FROM admin WHERE username = ?", (email_username,))
            admin = cursor.fetchone()
            conn.close()

            if admin and admin['password_hash'] == pwd_hash:
                session['role'] = 'admin'
                session['user_id'] = admin['id']
                session['user_name'] = admin['username']
                flash("Logged in successfully as Administrator.", "success")
                return redirect(url_for('admin_dashboard'))
            else:
                flash("Invalid username or password.", "danger")

        # ----------------------------------
        # STAFF LOGIN
        # ----------------------------------
        elif role == 'staff':
            cursor.execute("SELECT * FROM staff WHERE email = ?", (email_username,))
            staff = cursor.fetchone()
            conn.close()

            if not staff:
                flash("Invalid email or password.", "danger")
            elif staff['password_hash'] != pwd_hash:
                flash("Invalid email or password.", "danger")
            else:
                # Check staff account status
                if staff['status'] == 'pending':
                    flash("staff not yet approved, cannot log in", "warning")
                elif staff['status'] == 'blacklisted':
                    flash("staff is blacklisted, cannot log in", "danger")
                elif staff['status'] == 'approved':
                    session['role'] = 'staff'
                    session['user_id'] = staff['id']
                    session['user_name'] = staff['name']
                    flash(f"Welcome back, {staff['name']}!", "success")
                    return redirect(url_for('staff_dashboard'))
                else:
                    flash(f"Account status is '{staff['status']}'. Log in denied.", "warning")

        # ----------------------------------
        # USER/EXPLORER LOGIN
        # ----------------------------------
        elif role == 'user':
            cursor.execute("SELECT * FROM users WHERE email = ?", (email_username,))
            user = cursor.fetchone()
            conn.close()

            if not user:
                flash("Invalid email or password.", "danger")
            elif user['password_hash'] != pwd_hash:
                flash("Invalid email or password.", "danger")
            else:
                # Check user account status
                if user['status'] == 'blacklisted':
                    flash("user is blacklisted, cannot log in", "danger")
                elif user['status'] == 'active':
                    session['role'] = 'user'
                    session['user_id'] = user['id']
                    session['user_name'] = user['name']
                    flash(f"Welcome back, {user['name']}!", "success")
                    return redirect(url_for('user_dashboard'))
                else:
                    flash(f"Account status is '{user['status']}'. Log in denied.", "warning")
        else:
            conn.close()
            flash("Invalid role selected.", "danger")

    return render_template('login.html')

# ==========================================
# LOGOUT
# ==========================================
@app.route('/logout')
def logout():
    """
    Logout Route.
    Clears all active session keys and redirects to the home page.
    """
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for('home'))

# ==========================================
# DASHBOARDS
# ==========================================
@app.route('/admin/dashboard')
def admin_dashboard():
    """
    Administrator Dashboard.
    Requires role 'admin' in session.
    """
    if session.get('role') != 'admin':
        flash("Access denied. Please log in as Administrator.", "danger")
        return redirect(url_for('login'))
    return render_template('admin_dashboard.html')

@app.route('/staff/dashboard')
def staff_dashboard():
    """
    Staff Dashboard.
    Requires role 'staff' in session.
    """
    if session.get('role') != 'staff':
        flash("Access denied. Please log in as Staff.", "danger")
        return redirect(url_for('login'))
    return render_template('staff_dashboard.html')

@app.route('/user/dashboard')
def user_dashboard():
    """
    User/Explorer Dashboard.
    Requires role 'user' in session.
    """
    if session.get('role') != 'user':
        flash("Access denied. Please log in as User.", "danger")
        return redirect(url_for('login'))
    return render_template('user_dashboard.html')

if __name__ == '__main__':
    # Run the server in debug mode for development purposes
    app.run(debug=True)
