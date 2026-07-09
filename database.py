import os
import sqlite3
import hashlib

# Define the database file name
DB_NAME = 'trek.db'

def hash_password(password: str) -> str:
    """
    Hashes a password using the SHA-256 algorithm.
    This provides a basic, safe encoding for passwords without external library requirements.
    
    Args:
        password (str): The plain-text password to hash.
        
    Returns:
        str: The hexadecimal SHA-256 hash.
    """
    return hashlib.sha256(password.encode('utf-8')).hexdigest()

def get_db_connection(db_path=DB_NAME):
    """
    Establishes and returns a connection to the SQLite database.
    Enables foreign keys and returns rows as dictionaries for easier key-based access.
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row  # Enables access to columns by name like dictionary keys
    conn.execute("PRAGMA foreign_keys = ON;")  # Enforce foreign key constraints
    return conn

def init_db(db_path=DB_NAME):
    """
    Initializes the SQLite database by creating all necessary tables if they do not exist,
    and inserts the default administrator account.
    """
    # Establish connection
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    
    # 1. Admin Table
    # Stores administrator credentials (id, username, password_hash)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS admin (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    
    # 2. Staff Table
    # Stores staff details. status: 'pending' (default), 'approved', 'blacklisted'
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS staff (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            status TEXT DEFAULT 'pending'
        )
    """)
    
    # 3. Users Table
    # Stores customer/user details. status: 'active' (default), 'blacklisted'
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            status TEXT DEFAULT 'active'
        )
    """)
    
    # 4. Treks Table
    # Stores trek details. status: 'pending' (default), 'approved', etc.
    # assigned_staff_id references staff(id)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS treks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            location TEXT NOT NULL,
            difficulty TEXT NOT NULL,
            duration TEXT NOT NULL,
            available_slots INTEGER NOT NULL,
            assigned_staff_id INTEGER,
            status TEXT DEFAULT 'pending',
            start_date TEXT NOT NULL,
            end_date TEXT NOT NULL,
            FOREIGN KEY (assigned_staff_id) REFERENCES staff (id)
        )
    """)
    
    # 5. Bookings Table
    # Stores user bookings for treks. status: 'booked' (default), 'cancelled', etc.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            trek_id INTEGER NOT NULL,
            booking_date TEXT NOT NULL,
            status TEXT DEFAULT 'booked',
            FOREIGN KEY (user_id) REFERENCES users (id),
            FOREIGN KEY (trek_id) REFERENCES treks (id)
        )
    """)
    
    # Seed default admin credentials (username: 'admin', password: 'admin123')
    cursor.execute("SELECT COUNT(*) FROM admin WHERE username = 'admin'")
    if cursor.fetchone()[0] == 0:
        default_pwd_hash = hash_password('admin123')
        cursor.execute(
            "INSERT INTO admin (username, password_hash) VALUES (?, ?)",
            ('admin', default_pwd_hash)
        )
        print("Default administrator seeded: username='admin', password='admin123'")
    
    # Commit changes and clean up
    conn.commit()
    conn.close()
    print("Database tables initialized successfully.")

if __name__ == '__main__':
    # Initialize the database when run directly
    init_db()
