# SecureLogin
A secure login system built with Python (Flask) and SQLite.

## Features
- Password rules and a strength meter
- Salted password hashing (Werkzeug)
- 15-minute lockout after 5 wrong attempts
- Security alert and activity log
- CSRF protection and 30-minute sessions

## Run
    pip install -r requirements.txt
    python app.py
Open http://127.0.0.1:5000. Run `python view_data.py` to see the stored data.

## Limits
A learning project for local use. It has no HTTPS, no two-factor login and no per-IP rate limit.
