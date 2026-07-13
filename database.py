import os
import sqlite3
import hashlib

DB_NAME = 'trek.db'

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode('utf-8')).hexdigest()

def get_db_connection(db_path=DB_NAME):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row  
    conn.execute("PRAGMA foreign_keys = ON;")  
    return conn

def init_db(db_path=DB_NAME):

    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS admin (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS staff (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            status TEXT DEFAULT 'pending'
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            status TEXT DEFAULT 'active'
        )
    """)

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

    cursor.execute("SELECT COUNT(*) FROM admin WHERE username = 'admin'")
    if cursor.fetchone()[0] == 0:
        default_pwd_hash = hash_password('admin123')
        cursor.execute(
            "INSERT INTO admin (username, password_hash) VALUES (?, ?)",
            ('admin', default_pwd_hash)
        )
        print("Default administrator seeded: username='admin', password='admin123'")

    conn.commit()
    conn.close()
    print("Database tables initialized successfully.")

if __name__ == '__main__':

    init_db()
