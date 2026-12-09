"""
database.py — SQLite database operations for the Honeypot System.
Handles table creation, event insertion, and query functions.
"""

import sqlite3
import os

# database stored inside /instance folder
DATABASE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance')
DATABASE_PATH = os.path.join(DATABASE_DIR, 'honeypot.db')


def get_connection():
    """Create and return a database connection."""
    if not os.path.exists(DATABASE_DIR):
        os.makedirs(DATABASE_DIR)

    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row  # so we can access columns by name
    return conn


def init_db():
    """Create the events table if it doesn't exist yet."""
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_time TEXT NOT NULL,
            source_ip TEXT,
            http_method TEXT NOT NULL,
            request_path TEXT NOT NULL,
            user_agent TEXT,
            event_type TEXT NOT NULL,
            description TEXT,
            status_code INTEGER
        )
    ''')

    conn.commit()
    conn.close()
    print("[+] Database initialized successfully.")


def insert_event(event_data):
    """Insert a new security event record into the database."""
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute('''
            INSERT INTO events (event_time, source_ip, http_method, request_path,
                                user_agent, event_type, description, status_code)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            event_data['event_time'],
            event_data['source_ip'],
            event_data['http_method'],
            event_data['request_path'],
            event_data['user_agent'],
            event_data['event_type'],
            event_data['description'],
            event_data['status_code']
        ))
        conn.commit()
    except sqlite3.Error as e:
        print(f"[!] Database insert error: {e}")
    finally:
        conn.close()


def get_all_events(filters=None):
    """Retrieve events from the database with optional filters."""
    conn = get_connection()
    cursor = conn.cursor()

    query = "SELECT * FROM events"
    params = []
    conditions = []

    if filters:
        if filters.get('event_type'):
            conditions.append("event_type = ?")
            params.append(filters['event_type'])

        if filters.get('http_method'):
            conditions.append("http_method = ?")
            params.append(filters['http_method'])

        if filters.get('search'):
            conditions.append(
                "(request_path LIKE ? OR description LIKE ? OR source_ip LIKE ?)"
            )
            search_term = f"%{filters['search']}%"
            params.extend([search_term, search_term, search_term])

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY id DESC"

    cursor.execute(query, params)
    events = cursor.fetchall()
    conn.close()
    return events


def get_event_count():
    """Return total number of events stored."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM events")
    count = cursor.fetchone()[0]
    conn.close()
    return count


def get_category_counts():
    """Return event counts grouped by event_type."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT event_type, COUNT(*) as count
        FROM events
        GROUP BY event_type
        ORDER BY count DESC
    """)
    results = cursor.fetchall()
    conn.close()
    return results


def get_recent_events(limit=10):
    """Return the most recent events (default: last 10)."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
    events = cursor.fetchall()
    conn.close()
    return events


def get_unique_methods():
    """Return list of unique HTTP methods seen so far."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT DISTINCT http_method FROM events ORDER BY http_method")
    methods = [row[0] for row in cursor.fetchall()]
    conn.close()
    return methods


def get_unique_categories():
    """Return list of unique event categories."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT DISTINCT event_type FROM events ORDER BY event_type")
    categories = [row[0] for row in cursor.fetchall()]
    conn.close()
    return categories


def delete_event(event_id):
    """Delete a single event record by its ID."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM events WHERE id = ?", (event_id,))
    deleted = cursor.rowcount
    conn.commit()
    conn.close()
    return deleted > 0


def clear_all_events():
    """Delete all stored event records from the database."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM events")
    conn.commit()
    conn.close()
