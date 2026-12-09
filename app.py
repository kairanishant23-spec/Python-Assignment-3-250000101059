"""
app.py — Main Flask application for the Honeypot System.
Sets up routes, authentication, and connects everything together.

Sagar Bhandari & Gaurav Sharma
B.Tech Cyber Security — Major Project (2026-2027)
"""

import os
from functools import wraps
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from werkzeug.security import generate_password_hash, check_password_hash

from database import (
    init_db, insert_event, get_all_events, get_event_count,
    get_category_counts, get_recent_events,
    get_unique_methods, get_unique_categories,
    delete_event, clear_all_events
)
from honeypot import extract_metadata, classify_event, sanitize_input


# ════════════════════════════════════════════════════════════════════
#  Flask App Setup
# ════════════════════════════════════════════════════════════════════

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'honeypot-dev-key-change-in-production')

# Admin credentials — change these before any real deployment!
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD_HASH = generate_password_hash("admin123")


# ════════════════════════════════════════════════════════════════════
#  Authentication Decorator
# ════════════════════════════════════════════════════════════════════

def login_required(f):
    """Block access to admin pages if not logged in."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('logged_in'):
            flash("Please log in to access the dashboard.", "warning")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ════════════════════════════════════════════════════════════════════
#  Public Routes
# ════════════════════════════════════════════════════════════════════

@app.route('/')
def home():
    """Landing page — looks like a normal website."""
    return render_template('home.html')


# ════════════════════════════════════════════════════════════════════
#  Decoy Routes (these are the trap endpoints)
# ════════════════════════════════════════════════════════════════════

@app.route('/decoy-admin', methods=['GET', 'POST'])
def decoy_admin():
    """Fake admin panel — every visit gets logged."""
    _log_decoy_request(request)
    return render_template('home.html'), 200


@app.route('/decoy-login', methods=['GET', 'POST'])
def decoy_login():
    """Fake login page — logs all interactions."""
    _log_decoy_request(request)
    if request.method == 'POST':
        # don't process any submitted credentials — just log the attempt
        pass
    return render_template('home.html'), 200


@app.route('/decoy-api', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
def decoy_api():
    """Fake API endpoint — accepts any method, logs everything."""
    _log_decoy_request(request)
    return {"status": "ok", "message": "API endpoint active"}, 200


def _log_decoy_request(req):
    """
    Internal helper — extracts metadata from the request,
    classifies it, and stores the event in the database.
    """
    metadata = extract_metadata(req)

    # grab a bit of the request body for classification (if any)
    body = ""
    try:
        body = req.get_data(as_text=True)[:1024]
    except Exception:
        body = ""

    event_type, description = classify_event(
        metadata['request_path'],
        metadata['http_method'],
        metadata['user_agent'],
        body
    )

    event_data = {
        'event_time': metadata['event_time'],
        'source_ip': metadata['source_ip'],
        'http_method': metadata['http_method'],
        'request_path': metadata['request_path'],
        'user_agent': metadata['user_agent'],
        'event_type': event_type,
        'description': sanitize_input(description, max_length=500),
        'status_code': 200
    }

    insert_event(event_data)


# ════════════════════════════════════════════════════════════════════
#  Login / Logout
# ════════════════════════════════════════════════════════════════════

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Admin login page."""
    if session.get('logged_in'):
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session['logged_in'] = True
            session['username'] = username
            flash("Login successful. Welcome to the dashboard.", "success")
            return redirect(url_for('dashboard'))
        else:
            flash("Invalid username or password.", "danger")
            return redirect(url_for('login'))

    return render_template('login.html')


@app.route('/logout')
def logout():
    """Clear the session and log out."""
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for('home'))


# ════════════════════════════════════════════════════════════════════
#  Admin Dashboard (Protected)
# ════════════════════════════════════════════════════════════════════

@app.route('/dashboard')
@login_required
def dashboard():
    """Main dashboard — shows summary cards and recent events."""
    total_events = get_event_count()
    category_counts = get_category_counts()
    recent_events = get_recent_events(limit=10)

    return render_template(
        'dashboard.html',
        total_events=total_events,
        category_counts=category_counts,
        recent_events=recent_events
    )


@app.route('/events')
@login_required
def events():
    """Full event log with filtering and search."""
    filters = {}

    event_type = request.args.get('event_type', '').strip()
    http_method = request.args.get('http_method', '').strip()
    search = request.args.get('search', '').strip()

    if event_type:
        filters['event_type'] = event_type
    if http_method:
        filters['http_method'] = http_method
    if search:
        filters['search'] = search

    all_events = get_all_events(filters if filters else None)
    methods = get_unique_methods()
    categories = get_unique_categories()

    return render_template(
        'events.html',
        events=all_events,
        methods=methods,
        categories=categories,
        current_filters=filters
    )


@app.route('/events/delete/<int:event_id>', methods=['POST'])
@login_required
def delete_single_event(event_id):
    """Admin-only route to delete a single event record."""
    if delete_event(event_id):
        flash(f"Event #{event_id} deleted.", "info")
    else:
        flash(f"Event #{event_id} not found.", "warning")
    return redirect(url_for('events'))


@app.route('/events/clear', methods=['POST'])
@login_required
def clear_events():
    """Admin-only route to clear all stored event records."""
    clear_all_events()
    flash("All recorded events have been cleared.", "info")
    return redirect(url_for('events'))


# ════════════════════════════════════════════════════════════════════
#  Error Handlers
# ════════════════════════════════════════════════════════════════════

@app.errorhandler(404)
def page_not_found(e):
    """Custom 404 — doesn't reveal any internal details."""
    return render_template('404.html'), 404


@app.errorhandler(500)
def internal_error(e):
    """Custom 500 — no stack traces shown to visitors."""
    return render_template('500.html'), 500


# ════════════════════════════════════════════════════════════════════
#  Run the Application
# ════════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    init_db()
    print("[*] Honeypot System is running...")
    print("[*] Home:         http://127.0.0.1:5000/")
    print("[*] Dashboard:    http://127.0.0.1:5000/login")
    print("[*] Decoy routes: /decoy-admin, /decoy-login, /decoy-api")
    print("[*] Press Ctrl+C to stop the server.")

    try:
        from waitress import serve
        serve(app, host='127.0.0.1', port=5000)
    except ImportError:
        app.run(debug=False, host='127.0.0.1', port=5000)
