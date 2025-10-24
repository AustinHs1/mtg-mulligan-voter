from flask import Flask, render_template_string, request, jsonify, redirect, url_for, session
import json
import hashlib
import random
import sqlite3
import os
from functools import wraps
from urllib.parse import urlparse, urljoin
import bcrypt
import statistics

app = Flask(__name__)
# Use environment variable in production, fallback for development
app.secret_key = os.environ.get('SECRET_KEY', 'dev-key-change-in-production')
app.url_map.strict_slashes = False

# Session configuration
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['PERMANENT_SESSION_LIFETIME'] = 86400  # 24 hours

# Database setup
def init_db():
    conn = sqlite3.connect('mulligan.db')
    c = conn.cursor()
    
    # Check if we need to migrate from old schema
    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
    if not c.fetchone():
        # New database, create all tables
        c.execute('''CREATE TABLE IF NOT EXISTS users
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      username TEXT UNIQUE NOT NULL,
                      password_hash TEXT NOT NULL,
                      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    
    # Check if decks table needs migration
    c.execute("PRAGMA table_info(decks)")
    decks_columns = [row[1] for row in c.fetchall()]
    
    if not decks_columns:
        # Table doesn't exist, create it
        c.execute('''CREATE TABLE decks
                     (id TEXT PRIMARY KEY, name TEXT, decklist TEXT, 
                      created_by INTEGER, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      FOREIGN KEY (created_by) REFERENCES users(id))''')
    elif len(decks_columns) == 3:
        # Old schema, migrate it
        print("Migrating decks table...")
        c.execute('''CREATE TABLE decks_new
                     (id TEXT PRIMARY KEY, name TEXT, decklist TEXT, 
                      created_by INTEGER, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      FOREIGN KEY (created_by) REFERENCES users(id))''')
        c.execute('INSERT INTO decks_new (id, name, decklist, created_by, created_at) SELECT id, name, decklist, NULL, CURRENT_TIMESTAMP FROM decks')
        c.execute('DROP TABLE decks')
        c.execute('ALTER TABLE decks_new RENAME TO decks')
        print("Migration complete!")
    
    # Check if hands table needs migration
    c.execute("PRAGMA table_info(hands)")
    hands_columns = [row[1] for row in c.fetchall()]
    
    if not hands_columns:
        # Table doesn't exist, create it
        c.execute('''CREATE TABLE hands
                     (id TEXT PRIMARY KEY, cards TEXT, deck_id TEXT, resolved INTEGER DEFAULT 0,
                      FOREIGN KEY (deck_id) REFERENCES decks(id))''')
    elif 'keep_votes' in hands_columns:
        # Old schema with votes in hands table, migrate
        print("Migrating hands table...")
        c.execute('''CREATE TABLE hands_new
                     (id TEXT PRIMARY KEY, cards TEXT, deck_id TEXT, resolved INTEGER DEFAULT 0,
                      FOREIGN KEY (deck_id) REFERENCES decks(id))''')
        c.execute('INSERT INTO hands_new (id, cards, deck_id, resolved) SELECT id, cards, deck_id, 0 FROM hands')
        c.execute('DROP TABLE hands')
        c.execute('ALTER TABLE hands_new RENAME TO hands')
        print("Hands migration complete!")
    elif 'resolved' not in hands_columns:
        # Need to add resolved column
        print("Adding resolved column to hands table...")
        c.execute('ALTER TABLE hands ADD COLUMN resolved INTEGER DEFAULT 0')
        print("Resolved column added!")
    
    # Check if votes table needs migration
    c.execute("PRAGMA table_info(votes)")
    votes_columns = [row[1] for row in c.fetchall()]
    
    if not votes_columns:
        # Table doesn't exist, create it
        c.execute('''CREATE TABLE votes
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      user_id INTEGER NOT NULL,
                      hand_id TEXT NOT NULL,
                      vote_value REAL NOT NULL,
                      card_put_back TEXT,
                      voted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      FOREIGN KEY (user_id) REFERENCES users(id),
                      FOREIGN KEY (hand_id) REFERENCES hands(id),
                      UNIQUE(user_id, hand_id))''')
    elif 'vote_type' in [col[1] for col in c.execute("PRAGMA table_info(votes)")]:
        # Old schema with TEXT vote_type, migrate
        print("Migrating votes table to use numeric vote values...")
        c.execute('''CREATE TABLE votes_new
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      user_id INTEGER NOT NULL,
                      hand_id TEXT NOT NULL,
                      vote_value REAL NOT NULL,
                      card_put_back TEXT,
                      voted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      FOREIGN KEY (user_id) REFERENCES users(id),
                      FOREIGN KEY (hand_id) REFERENCES hands(id),
                      UNIQUE(user_id, hand_id))''')
        # Convert old votes: 'mulligan' -> 1, 'keep' -> 4
        c.execute('''INSERT INTO votes_new (id, user_id, hand_id, vote_value, voted_at)
                     SELECT id, user_id, hand_id, 
                     CASE WHEN vote_type = 'mulligan' THEN 1 ELSE 4 END,
                     voted_at FROM votes''')
        c.execute('DROP TABLE votes')
        c.execute('ALTER TABLE votes_new RENAME TO votes')
        print("Votes migration complete!")
    elif 'card_put_back' not in votes_columns:
        # Need to add card_put_back column
        print("Adding card_put_back column to votes table...")
        c.execute('ALTER TABLE votes ADD COLUMN card_put_back TEXT')
        print("card_put_back column added!")
    
    conn.commit()
    conn.close()

init_db()

# Helper function to check if redirect URL is safe
def is_safe_url(target):
    """Ensure the redirect target is safe (same domain)"""
    if not target:
        return False
    # Only allow relative URLs (starting with /)
    return target.startswith('/')

# Authentication decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            # Store the page they were trying to access
            next_url = request.url
            # Only store if it's a safe relative path
            parsed = urlparse(next_url)
            if parsed.path and parsed.path != '/login':
                session['next_url'] = parsed.path
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Helper functions for password hashing
def hash_password(password):
    """Hash a password using bcrypt with automatic salt generation"""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(password, hashed):
    """Verify a password against a bcrypt hash"""
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

# Login page template
LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Login - MTG Mulligan Voter</title>
    <style>
        body { font-family: Arial; max-width: 400px; margin: 100px auto; padding: 20px; background: #1a1a1a; color: #fff; }
        h1 { text-align: center; }
        input { width: 100%; padding: 12px; margin: 10px 0; box-sizing: border-box; background: #333; color: #fff; border: 1px solid #555; border-radius: 4px; }
        button { width: 100%; padding: 14px; font-size: 16px; cursor: pointer; background: #3498db; color: white; border: none; border-radius: 4px; margin-top: 10px; }
        button:hover { background: #2980b9; }
        .error { color: #e74c3c; background: #442222; padding: 10px; border-radius: 4px; margin: 10px 0; }
        .link { text-align: center; margin-top: 20px; }
        a { color: #3498db; text-decoration: none; }
    </style>
</head>
<body>
    <h1>MTG Mulligan Voter</h1>
    {% if error %}
    <div class="error">{{ error }}</div>
    {% endif %}
    <form method="POST">
        <input type="text" name="username" placeholder="Username" required autofocus>
        <input type="password" name="password" placeholder="Password" required>
        <button type="submit">Login</button>
    </form>
    <div class="link">
        <a href="/register">Don't have an account? Register</a>
    </div>
</body>
</html>
'''

# Register page template
REGISTER_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Register - MTG Mulligan Voter</title>
    <style>
        body { font-family: Arial; max-width: 400px; margin: 100px auto; padding: 20px; background: #1a1a1a; color: #fff; }
        h1 { text-align: center; }
        input { width: 100%; padding: 12px; margin: 10px 0; box-sizing: border-box; background: #333; color: #fff; border: 1px solid #555; border-radius: 4px; }
        button { width: 100%; padding: 14px; font-size: 16px; cursor: pointer; background: #2ecc71; color: white; border: none; border-radius: 4px; margin-top: 10px; }
        button:hover { background: #27ae60; }
        .error { color: #e74c3c; background: #442222; padding: 10px; border-radius: 4px; margin: 10px 0; }
        .link { text-align: center; margin-top: 20px; }
        a { color: #3498db; text-decoration: none; }
    </style>
</head>
<body>
    <h1>Register</h1>
    {% if error %}
    <div class="error">{{ error }}</div>
    {% endif %}
    <form method="POST">
        <input type="text" name="username" placeholder="Username" required autofocus>
        <input type="password" name="password" placeholder="Password" required minlength="6">
        <input type="password" name="confirm_password" placeholder="Confirm Password" required>
        <button type="submit">Register</button>
    </form>
    <div class="link">
        <a href="/login">Already have an account? Login</a>
    </div>
</body>
</html>
'''

# Home page template
HOME_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>MTG Mulligan Voter</title>
    <style>
        body { font-family: Arial; max-width: 800px; margin: 50px auto; padding: 20px; background: #1a1a1a; color: #fff; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 40px; }
        h1 { margin: 0; font-size: 36px; }
        .user-info { color: #aaa; }
        a { color: #3498db; text-decoration: none; margin-left: 15px; }
        .hero { text-align: center; margin: 60px 0; }
        .hero h2 { font-size: 28px; margin-bottom: 20px; color: #3498db; }
        .hero p { font-size: 18px; line-height: 1.8; color: #ccc; margin: 20px 0; }
        .features { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 30px; margin: 50px 0; }
        .feature { background: #2c3e50; padding: 25px; border-radius: 8px; }
        .feature h3 { color: #3498db; margin-top: 0; }
        .feature p { line-height: 1.6; color: #bbb; }
        .cta { text-align: center; margin: 60px 0; }
        .cta-button { display: inline-block; padding: 20px 50px; font-size: 20px; background: #2ecc71; color: white; border-radius: 8px; text-decoration: none; font-weight: bold; transition: all 0.3s; }
        .cta-button:hover { background: #27ae60; transform: translateY(-2px); box-shadow: 0 6px 12px rgba(46, 204, 113, 0.3); }
        @media (max-width: 900px) {
            .features { grid-template-columns: 1fr; }
        }
        @media (max-width: 768px) {
            .hero h2 { font-size: 24px; }
            .hero p { font-size: 16px; }
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>MTG Mulligan Voter</h1>
        <div class="user-info">
            {{ username }} | <a href="/build">Build</a> | <a href="/profile">Profile</a> | <a href="/logout">Logout</a>
        </div>
    </div>
    
    <div class="hero">
        <h2>Practice Your Mulligan Decisions</h2>
        <p>Improve your Magic: The Gathering gameplay by crowdsourcing mulligan decisions. Load your deck, vote on random opening hands, and see what the community thinks.</p>
    </div>
    
    <div class="features">
        <div class="feature">
            <h3>📋 Load Your Deck</h3>
            <p>Paste in your decklist and the app will generate random 7-card opening hands from it.</p>
        </div>
        
        <div class="feature">
            <h3>🗳️ Vote on Hands</h3>
            <p>Decide if you'd mulligan or keep, with options from "Mulligan" to "Snap Keep".</p>
        </div>
        
        <div class="feature">
            <h3>📊 See Results</h3>
            <p>View the choices other players made.</p>
        </div>
    </div>
    
    <div class="cta">
        <a href="/build" class="cta-button">Build a Deck →</a>
    </div>
</body>
</html>
'''

# Build deck page template
BUILD_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Build Deck - MTG Mulligan Voter</title>
    <style>
        body { font-family: Arial; max-width: 600px; margin: 50px auto; padding: 20px; background: #1a1a1a; color: #fff; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 30px; }
        h1 { margin: 0; }
        .user-info { color: #aaa; }
        a { color: #3498db; text-decoration: none; margin-left: 15px; }
        input, textarea { width: 100%; padding: 10px; margin: 10px 0; box-sizing: border-box; background: #333; color: #fff; border: 1px solid #555; border-radius: 4px; }
        button { padding: 12px 24px; font-size: 16px; cursor: pointer; background: #3498db; color: white; border: none; border-radius: 4px; }
        button:hover { background: #2980b9; }
        textarea { height: 300px; font-family: monospace; }
        label { display: block; margin-top: 15px; font-weight: bold; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Build a Deck</h1>
        <div class="user-info">
            {{ username }} | <a href="/home">Home</a> | <a href="/profile">Profile</a> | <a href="/logout">Logout</a>
        </div>
    </div>
    
    <form action="/api/deck" method="POST">
        <label>Deck Name:</label>
        <input type="text" name="name" required placeholder="e.g., Rakdos Burn">
        
        <label>Decklist:</label>
        <textarea name="decklist" required placeholder="4 Lightning Bolt&#10;4 Monastery Swiftspear&#10;20 Mountain&#10;..."></textarea>
        
        <button type="submit">Load Deck</button>
    </form>
</body>
</html>
'''

# Profile page template
PROFILE_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Profile - MTG Mulligan Voter</title>
    <style>
        body { font-family: Arial; max-width: 800px; margin: 50px auto; padding: 20px; background: #1a1a1a; color: #fff; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 30px; }
        h1 { margin: 0; }
        .user-info { color: #aaa; }
        a { color: #3498db; text-decoration: none; margin-left: 15px; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 30px 0; }
        .stat-card { background: #2c3e50; padding: 20px; border-radius: 8px; text-align: center; }
        .stat-value { font-size: 36px; font-weight: bold; color: #3498db; }
        .stat-label { font-size: 14px; color: #aaa; margin-top: 5px; }
        .section { margin: 40px 0; }
        .section h2 { color: #3498db; border-bottom: 2px solid #3498db; padding-bottom: 10px; }
        .deck-list { list-style: none; padding: 0; }
        .deck-item { background: #2c3e50; padding: 15px 20px; margin: 10px 0; border-radius: 8px; display: flex; justify-content: space-between; align-items: center; }
        .deck-name { font-size: 18px; font-weight: bold; }
        .deck-stats { color: #aaa; font-size: 14px; }
        .deck-link { color: #3498db; text-decoration: none; padding: 8px 16px; background: #34495e; border-radius: 4px; }
        .deck-link:hover { background: #445566; }
        .empty-state { text-align: center; padding: 40px; color: #aaa; }
    </style>
</head>
<body>
    <div class="header">
        <h1>{{ profile_username }}'s Profile</h1>
        <div class="user-info">
            {{ username }} | <a href="/home">Home</a> | <a href="/build">Build</a> | <a href="/logout">Logout</a>
        </div>
    </div>
    
    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-value">{{ total_votes }}</div>
            <div class="stat-label">Total Votes</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{{ decks_voted }}</div>
            <div class="stat-label">Decks Voted On</div>
        </div>
    </div>
    
    <div class="section">
        <h2>Recent Activity</h2>
        {% if recent_decks %}
        <ul class="deck-list">
            {% for deck in recent_decks %}
            <li class="deck-item">
                <div>
                    <div class="deck-name">{{ deck.name }}</div>
                    <div class="deck-stats">{{ deck.vote_count }} vote{{ 's' if deck.vote_count != 1 else '' }} • Last voted {{ deck.last_voted }}</div>
                </div>
                <a href="/deck/{{ deck.id }}" class="deck-link">View Deck →</a>
            </li>
            {% endfor %}
        </ul>
        {% else %}
        <div class="empty-state">
            <p>No voting activity yet. <a href="/build">Build a deck</a> to get started!</p>
        </div>
        {% endif %}
    </div>
</body>
</html>
'''

# Decklist page template
DECKLIST_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>{{ deck_name }} - Decklist</title>
    <style>
        body { font-family: Arial; max-width: 800px; margin: 20px auto; padding: 20px; background: #1a1a1a; color: #fff; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 30px; }
        h1 { margin: 0; }
        .user-info { color: #aaa; }
        a { color: #3498db; text-decoration: none; margin-left: 15px; }
        .decklist { background: #2c3e50; padding: 20px; border-radius: 8px; margin: 20px 0; }
        .decklist pre { margin: 0; white-space: pre-wrap; font-family: monospace; line-height: 1.6; }
        .actions { display: flex; gap: 15px; justify-content: center; margin: 30px 0; }
        .btn { padding: 15px 40px; font-size: 18px; cursor: pointer; border: none; border-radius: 5px; text-decoration: none; display: inline-block; font-weight: bold; }
        .vote-btn { background: #2ecc71; color: white; }
        .vote-btn:hover { background: #27ae60; }
        .results-btn { background: #3498db; color: white; }
        .results-btn:hover { background: #2980b9; }
    </style>
</head>
<body>
    <div class="header">
        <h1>{{ deck_name }} - Vote</h1>
        <div class="user-info">
            {{ username }} | <a href="/home">Home</a> | <a href="/build">Build</a> | <a href="/logout">Logout</a>
        </div>
    </div>
    
    <div class="actions">
        <a href="/deck/{{ deck_id }}/vote" class="btn vote-btn">Vote!</a>
        <a href="/deck/{{ deck_id }}/results" class="btn results-btn">Results</a>
    </div>
    
    <div class="decklist">
        <h2 style="margin-top: 0;">Decklist</h2>
        <pre>{{ decklist }}</pre>
    </div>
</body>
</html>
'''

# Deck page template
DECK_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>{{ deck_name }} - Mulligan Voter</title>
    <style>
        body { font-family: Arial; max-width: 1100px; margin: 20px auto; padding: 20px; background: #1a1a1a; color: #fff; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        h1 { margin: 0; }
        .user-info { color: #aaa; }
        a { color: #3498db; text-decoration: none; margin-left: 15px; }
        #hand { display: flex; justify-content: center; flex-wrap: wrap; gap: 10px; margin: 20px 0; min-height: 350px; position: relative; }
        .card-wrapper { position: relative; width: 180px; }
        .card { width: 180px; border-radius: 8px; background: #333; cursor: pointer; transition: all 0.2s; }
        .card.selectable:hover { transform: translateY(-10px); box-shadow: 0 8px 16px rgba(52, 152, 219, 0.5); }
        .card.selected { transform: translateY(-10px); box-shadow: 0 8px 16px rgba(231, 76, 60, 0.8); border: 3px solid #e74c3c; }
        .card-percentage { position: absolute; top: 10px; left: 50%; transform: translateX(-50%); background: rgba(0, 0, 0, 0.85); color: #fff; padding: 8px 16px; border-radius: 20px; font-size: 18px; font-weight: bold; border: 2px solid #e74c3c; z-index: 10; }
        .loading { text-align: center; padding: 50px; color: #aaa; }
        .buttons { text-align: center; margin: 20px 0; }
        .vote-grid { display: flex; flex-wrap: wrap; gap: 8px; justify-content: center; max-width: 1000px; margin: 0 auto 30px; }
        .vote-btn { padding: 12px 18px; font-size: 15px; cursor: pointer; border: none; border-radius: 5px; font-weight: bold; transition: all 0.2s; flex: 1; min-width: 140px; }
        .vote-btn:hover { transform: translateY(-2px); box-shadow: 0 4px 8px rgba(0,0,0,0.3); }
        .vote-0 { background: #c0392b; color: white; } .vote-0:hover { background: #a93226; }
        .vote-1 { background: #e74c3c; color: white; } .vote-1:hover { background: #cb4335; }
        .vote-2 { background: #e67e22; color: white; } .vote-2:hover { background: #ca6f1e; }
        .vote-2-5 { background: #d68910; color: white; } .vote-2-5:hover { background: #b9770e; }
        .vote-3 { background: #f39c12; color: white; } .vote-3:hover { background: #d68910; }
        .vote-4 { background: #27ae60; color: white; } .vote-4:hover { background: #229954; }
        .vote-5 { background: #1e8449; color: white; } .vote-5:hover { background: #186a3b; }
        @media (max-width: 900px) {
            .vote-grid { flex-direction: column; max-width: 300px; }
            .vote-btn { min-width: auto; }
        }
        button { padding: 15px 40px; font-size: 18px; margin: 0 10px; cursor: pointer; border: none; border-radius: 5px; }
        .generate { background: #3498db; color: white; }
        .generate:hover { background: #2980b9; }
        #results { text-align: center; font-size: 18px; margin: 20px 0; line-height: 1.6; }
        .hidden { display: none; }
        #cardSelectPrompt { text-align: center; font-size: 20px; color: #f39c12; margin: 20px 0; font-weight: bold; }
    </style>
</head>
<body>
    <div class="header">
        <h1>{{ deck_name }}</h1>
        <div class="user-info">
            {{ username }} | <a href="/home">Home</a> | <a href="/build">Build</a> | <a href="/profile">Profile</a> | <a href="/logout">Logout</a>
        </div>
    </div>
    
    <div id="voteButtons" class="hidden">
        <div class="vote-grid">
            <button class="vote-btn vote-1" onclick="vote(1)">Mulligan</button>
            <button class="vote-btn vote-2" onclick="vote(2)">Weak Mulligan</button>
            <button class="vote-btn vote-3" onclick="vote(3)">Weak Keep</button>
            <button class="vote-btn vote-4" onclick="vote(4)">Keep</button>
            <button class="vote-btn vote-5" onclick="vote(5)">Snap Keep</button>
            <button class="vote-btn vote-2-5" onclick="vote(2.5)">Depends on Play/Draw</button>
        </div>
    </div>
    
    <div id="cardSelectPrompt" class="hidden">
        👆 Click on the card you would put back if this was a mulligan to 6
    </div>
    
    <div id="results" class="hidden"></div>
    
    <div class="buttons">
        <button id="generateBtn" class="generate" onclick="generateHand()">Generate Hand</button>
    </div>
    
    <div id="hand"></div>
    
    <div style="text-align: center; margin-top: 20px;">
        <a href="/deck/{{ deck_id }}" style="color: #3498db; text-decoration: none;">← Back to Deck</a> | 
        <a href="/deck/{{ deck_id }}/results" style="color: #3498db; text-decoration: none;">View All Results</a>
    </div>

    <script>
        const deckId = "{{ deck_id }}";
        const handId = "{{ hand_id }}";
        const hasVoted = {{ 'true' if has_voted else 'false' }};
        let currentVoteValue = null;
        let selectedCard = null;
        const cards = {{ cards | safe }};
        
        document.addEventListener('DOMContentLoaded', function() {
            renderHand();
            
            if (hasVoted) {
                showResults({{ vote_stats | safe }});
                document.getElementById('generateBtn').textContent = 'Next Hand';
            } else {
                document.getElementById('voteButtons').classList.remove('hidden');
                document.getElementById('generateBtn').classList.add('hidden');
            }
        });
        
        function renderHand() {
            const handDiv = document.getElementById('hand');
            handDiv.innerHTML = '';
            
            for (let i = 0; i < cards.length; i++) {
                const cardName = cards[i];
                const wrapper = document.createElement('div');
                wrapper.className = 'card-wrapper';
                
                const img = document.createElement('img');
                img.className = 'card';
                img.dataset.index = i;
                img.dataset.name = cardName;
                img.onerror = function() {
                    this.alt = cardName;
                    this.style.background = '#444';
                    this.style.display = 'flex';
                    this.style.alignItems = 'center';
                    this.style.justifyContent = 'center';
                    this.style.padding = '10px';
                    this.style.fontSize = '14px';
                    this.style.textAlign = 'center';
                    this.style.wordBreak = 'break-word';
                };
                img.src = `https://api.scryfall.com/cards/named?fuzzy=${encodeURIComponent(cardName)}&format=image`;
                img.alt = cardName;
                
                wrapper.appendChild(img);
                handDiv.appendChild(wrapper);
            }
        }
        
        function generateHand() {
            window.location.href = `/deck/${deckId}/vote`;
        }
        
        async function vote(value) {
            currentVoteValue = value;
            
            // If voting to keep (3, 4, or 5), ask which card to put back
            if (value >= 3) {
                document.getElementById('voteButtons').classList.add('hidden');
                document.getElementById('cardSelectPrompt').classList.remove('hidden');
                
                // Make cards selectable
                const cardElements = document.querySelectorAll('.card');
                cardElements.forEach(card => {
                    card.classList.add('selectable');
                    card.onclick = function() {
                        // Remove selection from all cards
                        cardElements.forEach(c => c.classList.remove('selected'));
                        // Select this card
                        this.classList.add('selected');
                        selectedCard = this.dataset.name;
                        
                        // Submit the vote
                        submitVote();
                    };
                });
            } else {
                // Mulligan votes don't need card selection
                submitVote();
            }
        }
        
        async function submitVote() {
            const res = await fetch('/api/vote', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({
                    hand_id: handId, 
                    vote_value: currentVoteValue,
                    card_put_back: selectedCard
                })
            });
            const data = await res.json();
            
            document.getElementById('voteButtons').classList.add('hidden');
            document.getElementById('cardSelectPrompt').classList.add('hidden');
            document.getElementById('generateBtn').classList.remove('hidden');
            document.getElementById('generateBtn').textContent = 'Next Hand';
            
            // Remove click handlers and selectable class
            const cardElements = document.querySelectorAll('.card');
            cardElements.forEach(card => {
                card.classList.remove('selectable', 'selected');
                card.onclick = null;
            });
            
            showResults(data);
        }
        
        function showResults(data) {
            const voteLabels = {
                0: 'Snap Mulligan',
                1: 'Mulligan',
                2: 'Weak Mulligan',
                2.5: 'Depends on Play/Draw',
                3: 'Weak Keep',
                4: 'Keep',
                5: 'Snap Keep'
            };
            let html = `<strong>Average: ${data.average.toFixed(2)}</strong> | Total Votes: ${data.total}<br>`;
            
            for (const [value, label] of Object.entries(voteLabels)) {
                const numValue = parseFloat(value);
                const count = data.distribution[numValue] || 0;
                const pct = data.total > 0 ? Math.round(count / data.total * 100) : 0;
                if (count > 0) {
                    html += `${label}: ${count} (${pct}%) | `;
                }
            }
            
            if (data.resolved) {
                html += '<br><strong style="color: #2ecc71;">✓ RESOLVED</strong>';
            } else if (data.total >= 5) {
                html += '<br><em style="color: #e67e22;">More votes needed for consensus</em>';
            }
            
            document.getElementById('results').innerHTML = html;
            document.getElementById('results').classList.remove('hidden');
            
            // Show card put back percentages
            if (data.card_percentages) {
                displayCardPercentages(data.card_percentages);
            }
        }
        
        function displayCardPercentages(percentages) {
            const wrappers = document.querySelectorAll('.card-wrapper');
            wrappers.forEach((wrapper, index) => {
                const cardName = cards[index];
                const pct = percentages[cardName];
                
                if (pct && pct > 0) {
                    const pctDiv = document.createElement('div');
                    pctDiv.className = 'card-percentage';
                    pctDiv.textContent = `${Math.round(pct)}%`;
                    wrapper.appendChild(pctDiv);
                }
            });
        }
    </script>
</body>
</html>
'''

# Results page template
RESULTS_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>{{ deck_name }} - Results</title>
    <style>
        body { font-family: Arial; max-width: 1200px; margin: 20px auto; padding: 20px; background: #1a1a1a; color: #fff; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        h1 { margin: 0; }
        .user-info { color: #aaa; }
        a { color: #3498db; text-decoration: none; margin-left: 15px; }
        .hand-row { border: 1px solid #444; margin: 20px 0; padding: 15px; border-radius: 8px; position: relative; }
        .hand-row.resolved { border-color: #2ecc71; background: rgba(46, 204, 113, 0.05); }
        .resolved-badge { position: absolute; top: 15px; right: 15px; background: #2ecc71; color: white; padding: 5px 12px; border-radius: 4px; font-size: 14px; font-weight: bold; }
        .your-vote-badge { position: absolute; top: 50px; right: 15px; background: #3498db; color: white; padding: 5px 12px; border-radius: 4px; font-size: 14px; font-weight: bold; }
        .pagination { display: flex; justify-content: center; align-items: center; gap: 15px; margin: 30px 0; }
        .pagination a, .pagination span { padding: 10px 20px; background: #2c3e50; border-radius: 4px; text-decoration: none; color: #fff; }
        .pagination a:hover { background: #34495e; }
        .pagination .current { background: #3498db; font-weight: bold; }
        .pagination .disabled { background: #1a1a1a; color: #666; cursor: not-allowed; }
        .hand-cards { display: flex; gap: 5px; flex-wrap: wrap; margin: 10px 0; }
        .card-wrapper { position: relative; }
        .hand-cards img { width: 100px; border-radius: 4px; }
        .card-percentage { position: absolute; top: 5px; left: 50%; transform: translateX(-50%); background: rgba(0, 0, 0, 0.85); color: #fff; padding: 4px 10px; border-radius: 12px; font-size: 14px; font-weight: bold; border: 2px solid #e74c3c; z-index: 10; }
        .votes { font-size: 16px; margin-top: 10px; line-height: 1.8; }
        .vote-bar { display: flex; align-items: center; margin: 5px 0; }
        .vote-label { width: 150px; font-weight: bold; }
        .vote-progress { flex: 1; height: 20px; background: #333; border-radius: 3px; overflow: hidden; margin: 0 10px; }
        .vote-fill { height: 100%; transition: width 0.3s; }
        .vote-0-fill { background: #c0392b; }
        .vote-1-fill { background: #e74c3c; }
        .vote-2-fill { background: #e67e22; }
        .vote-2-5-fill { background: #d68910; }
        .vote-3-fill { background: #f39c12; }
        .vote-4-fill { background: #27ae60; }
        .vote-5-fill { background: #1e8449; }
        .vote-count { width: 80px; text-align: right; }
        .nav-links { margin-bottom: 20px; }
        .stats { background: #2c3e50; padding: 10px 15px; border-radius: 4px; margin-top: 10px; }
    </style>
</head>
<body>
    <div class="header">
        <h1>{{ deck_name }} - Results</h1>
        <div class="user-info">
            {{ username }} | <a href="/home">Home</a> | <a href="/build">Build</a> | <a href="/profile">Profile</a> | <a href="/logout">Logout</a>
        </div>
    </div>
    
    <div class="nav-links">
        <a href="/deck/{{ deck_id }}">← Back to deck</a> | 
        <a href="/deck/{{ deck_id }}/vote">Vote on hands</a>
    </div>
    
    {% if total_pages > 0 %}
    <div class="pagination">
        {% if page > 1 %}
        <a href="/deck/{{ deck_id }}/results?page={{ page - 1 }}">← Previous</a>
        {% else %}
        <span class="disabled">← Previous</span>
        {% endif %}
        
        <span class="current">Page {{ page }} of {{ total_pages }}</span>
        
        {% if page < total_pages %}
        <a href="/deck/{{ deck_id }}/results?page={{ page + 1 }}">Next →</a>
        {% else %}
        <span class="disabled">Next →</span>
        {% endif %}
    </div>
    {% endif %}
    
    {% if hands %}
        {% for hand in hands %}
        <div class="hand-row {% if hand.resolved %}resolved{% endif %}">
            {% if hand.resolved %}
            <div class="resolved-badge">✓ RESOLVED</div>
            {% endif %}
            {% if hand.user_vote %}
            <div class="your-vote-badge">You: {{ hand.user_vote_label }}</div>
            {% endif %}
            
            <div class="hand-cards">
                {% for card_name in hand.cards %}
                <div class="card-wrapper">
                    <img src="https://api.scryfall.com/cards/named?fuzzy={{ card_name|urlencode }}&format=image" alt="{{ card_name }}">
                    {% if hand.card_percentages[card_name] and hand.card_percentages[card_name] > 0 %}
                    <div class="card-percentage">{{ "%.0f"|format(hand.card_percentages[card_name]) }}%</div>
                    {% endif %}
                </div>
                {% endfor %}
            </div>
            
            <div class="stats">
                <strong>Average: {{ "%.2f"|format(hand.average) }}</strong> | 
                Total Votes: {{ hand.total_votes }}
                {% if hand.std_dev %}
                | Standard Deviation: {{ "%.2f"|format(hand.std_dev) }}
                {% endif %}
                {% if hand.keep_votes > 0 %}
                | Keep Votes: {{ hand.keep_votes }}
                {% endif %}
            </div>
            
            <div class="votes">
                {% for vote_val, vote_label in [(0, 'Snap Mulligan'), (1, 'Mulligan'), (2, 'Weak Mulligan'), (2.5, 'Depends on Play/Draw'), (3, 'Weak Keep'), (4, 'Keep'), (5, 'Snap Keep')] %}
                {% if hand.distribution[vote_val] > 0 %}
                <div class="vote-bar">
                    <div class="vote-label">{{ vote_label }}:</div>
                    <div class="vote-progress">
                        <div class="vote-fill vote-{{ vote_val|replace('.', '-') }}-fill" style="width: {{ (hand.distribution[vote_val] / hand.total_votes * 100)|int }}%"></div>
                    </div>
                    <div class="vote-count">{{ hand.distribution[vote_val] }} ({{ (hand.distribution[vote_val] / hand.total_votes * 100)|int }}%)</div>
                </div>
                {% endif %}
                {% endfor %}
            </div>
        </div>
        {% endfor %}
    {% else %}
        {% if total_pages == 0 %}
        <p>No hands have been voted on yet.</p>
        {% else %}
        <p>No hands on this page.</p>
        {% endif %}
    {% endif %}
    
    {% if total_pages > 0 %}
    <div class="pagination">
        {% if page > 1 %}
        <a href="/deck/{{ deck_id }}/results?page={{ page - 1 }}">← Previous</a>
        {% else %}
        <span class="disabled">← Previous</span>
        {% endif %}
        
        <span class="current">Page {{ page }} of {{ total_pages }}</span>
        
        {% if page < total_pages %}
        <a href="/deck/{{ deck_id }}/results?page={{ page + 1 }}">Next →</a>
        {% else %}
        <span class="disabled">Next →</span>
        {% endif %}
    </div>
    {% endif %}
</body>
</html>
'''

# Authentication routes
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = sqlite3.connect('mulligan.db')
        c = conn.cursor()
        c.execute('SELECT id, password_hash FROM users WHERE username = ?', (username,))
        user = c.fetchone()
        conn.close()
        
        if user and verify_password(password, user[1]):
            session.permanent = True
            session['user_id'] = user[0]
            session['username'] = username
            
            # Check if there's a page they were trying to access
            next_url = session.pop('next_url', None)
            if next_url and is_safe_url(next_url):
                return redirect(next_url)
            return redirect(url_for('home'))
        else:
            return render_template_string(LOGIN_TEMPLATE, error="Invalid username or password")
    
    return render_template_string(LOGIN_TEMPLATE)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        
        if password != confirm_password:
            return render_template_string(REGISTER_TEMPLATE, error="Passwords do not match")
        
        if len(password) < 6:
            return render_template_string(REGISTER_TEMPLATE, error="Password must be at least 6 characters")
        
        conn = sqlite3.connect('mulligan.db')
        c = conn.cursor()
        
        try:
            c.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)',
                     (username, hash_password(password)))
            conn.commit()
            user_id = c.lastrowid
            conn.close()
            
            session.permanent = True
            session['user_id'] = user_id
            session['username'] = username
            
            # Check if there's a page they were trying to access
            next_url = session.pop('next_url', None)
            if next_url:
                return redirect(next_url)
            return redirect(url_for('home'))
        except sqlite3.IntegrityError:
            conn.close()
            return render_template_string(REGISTER_TEMPLATE, error="Username already exists")
    
    return render_template_string(REGISTER_TEMPLATE)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# Main routes
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('home'))
    return redirect(url_for('login'))

@app.route('/home')
@login_required
def home():
    return render_template_string(HOME_TEMPLATE, username=session['username'])

@app.route('/build')
@login_required
def build():
    return render_template_string(BUILD_TEMPLATE, username=session['username'])

@app.route('/profile')
@login_required
def profile():
    user_id = session['user_id']
    username = session['username']
    
    conn = sqlite3.connect('mulligan.db')
    c = conn.cursor()
    
    # Get total votes by user
    c.execute('SELECT COUNT(*) FROM votes WHERE user_id = ?', (user_id,))
    total_votes = c.fetchone()[0]
    
    # Get unique decks the user voted on
    c.execute('''SELECT COUNT(DISTINCT d.id) 
                 FROM votes v 
                 JOIN hands h ON v.hand_id = h.id 
                 JOIN decks d ON h.deck_id = d.id 
                 WHERE v.user_id = ?''', (user_id,))
    decks_voted = c.fetchone()[0]
    
    # Get last 5 decks voted on with details
    c.execute('''SELECT d.id, d.name, COUNT(v.id) as vote_count, 
                 MAX(v.voted_at) as last_voted
                 FROM votes v
                 JOIN hands h ON v.hand_id = h.id
                 JOIN decks d ON h.deck_id = d.id
                 WHERE v.user_id = ?
                 GROUP BY d.id, d.name
                 ORDER BY MAX(v.voted_at) DESC
                 LIMIT 5''', (user_id,))
    
    recent_decks_raw = c.fetchall()
    conn.close()
    
    # Format the recent decks
    recent_decks = []
    for deck_id, name, vote_count, last_voted in recent_decks_raw:
        # Format the timestamp (simple format)
        from datetime import datetime
        try:
            dt = datetime.fromisoformat(last_voted)
            # Simple relative time
            now = datetime.now()
            diff = now - dt
            if diff.days == 0:
                time_ago = "today"
            elif diff.days == 1:
                time_ago = "yesterday"
            elif diff.days < 7:
                time_ago = f"{diff.days} days ago"
            elif diff.days < 30:
                time_ago = f"{diff.days // 7} weeks ago"
            else:
                time_ago = f"{diff.days // 30} months ago"
        except:
            time_ago = "recently"
        
        recent_decks.append({
            'id': deck_id,
            'name': name,
            'vote_count': vote_count,
            'last_voted': time_ago
        })
    
    return render_template_string(PROFILE_TEMPLATE,
                                   username=username,
                                   profile_username=username,
                                   total_votes=total_votes,
                                   decks_voted=decks_voted,
                                   recent_decks=recent_decks)

@app.route('/api/deck', methods=['POST'])
@login_required
def create_deck():
    name = request.form['name']
    decklist_text = request.form['decklist']
    
    # Parse decklist
    cards = []
    for line in decklist_text.strip().split('\n'):
        line = line.strip()
        if not line:
            continue
        parts = line.split(' ', 1)
        if len(parts) == 2:
            try:
                count = int(parts[0])
                card_name = parts[1]
                cards.extend([card_name] * count)
            except ValueError:
                cards.append(line)
        else:
            cards.append(line)
    
    # Generate deck ID
    deck_id = hashlib.md5(f"{name}{json.dumps(cards)}".encode()).hexdigest()[:12]
    
    # Save deck
    conn = sqlite3.connect('mulligan.db')
    c = conn.cursor()
    c.execute('INSERT OR REPLACE INTO decks VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)', 
              (deck_id, name, json.dumps(cards), session['user_id']))
    conn.commit()
    conn.close()
    
    return redirect(f'/deck/{deck_id}')

@app.route('/deck/<deck_id>')
@login_required
def view_deck_info(deck_id):
    """Show decklist with Vote and Results buttons"""
    conn = sqlite3.connect('mulligan.db')
    c = conn.cursor()
    
    c.execute('SELECT name, decklist FROM decks WHERE id = ?', (deck_id,))
    deck_result = c.fetchone()
    conn.close()
    
    if not deck_result:
        return "Deck not found", 404
    
    # Parse decklist for display
    cards = json.loads(deck_result[1])
    card_counts = {}
    for card in cards:
        card_counts[card] = card_counts.get(card, 0) + 1
    
    # Format as decklist text
    decklist_text = '\n'.join([f"{count} {card}" for card, count in sorted(card_counts.items())])
    
    return render_template_string(DECKLIST_TEMPLATE,
                                   deck_name=deck_result[0],
                                   deck_id=deck_id,
                                   decklist=decklist_text,
                                   username=session['username'])

@app.route('/deck/<deck_id>/vote')
@login_required
def view_deck(deck_id):
    """Find and redirect to a hand to vote on"""
    user_id = session['user_id']
    
    conn = sqlite3.connect('mulligan.db')
    c = conn.cursor()
    
    # Check deck exists
    c.execute('SELECT name, decklist FROM decks WHERE id = ?', (deck_id,))
    deck_result = c.fetchone()
    if not deck_result:
        conn.close()
        return "Deck not found", 404
    
    # Get unresolved hands for this deck that user hasn't voted on
    c.execute('''SELECT h.id FROM hands h
                 LEFT JOIN votes v ON h.id = v.hand_id AND v.user_id = ?
                 WHERE h.deck_id = ? AND h.resolved = 0 AND v.id IS NULL
                 LIMIT 1''', (user_id, deck_id))
    available_hand = c.fetchone()
    
    if available_hand:
        conn.close()
        return redirect(f'/deck/{deck_id}/{available_hand[0]}')
    
    # No available unresolved hands, generate new one
    decklist = json.loads(deck_result[1])
    
    # Keep generating until we get a hand user hasn't voted on
    max_attempts = 100
    for _ in range(max_attempts):
        hand = random.sample(decklist, min(7, len(decklist)))
        hand_id = hashlib.md5(json.dumps(sorted(hand)).encode()).hexdigest()[:12]
        
        # Check if user already voted on this hand
        c.execute('SELECT id FROM votes WHERE user_id = ? AND hand_id = ?', (user_id, hand_id))
        if c.fetchone():
            continue
        
        # Check if hand exists in DB
        c.execute('SELECT id FROM hands WHERE id = ?', (hand_id,))
        if not c.fetchone():
            # New hand, insert it
            c.execute('INSERT INTO hands VALUES (?, ?, ?, 0)', 
                      (hand_id, json.dumps(hand), deck_id))
            conn.commit()
        
        conn.close()
        return redirect(f'/deck/{deck_id}/{hand_id}')
    
    conn.close()
    return "All possible hands have been voted on!", 200

@app.route('/deck/<deck_id>/<hand_id>')
@login_required
def view_hand(deck_id, hand_id):
    user_id = session['user_id']
    
    conn = sqlite3.connect('mulligan.db')
    c = conn.cursor()
    
    # Get deck name
    c.execute('SELECT name FROM decks WHERE id = ?', (deck_id,))
    deck_result = c.fetchone()
    if not deck_result:
        conn.close()
        return "Deck not found", 404
    
    # Get hand
    c.execute('SELECT cards, resolved FROM hands WHERE id = ?', (hand_id,))
    hand_result = c.fetchone()
    if not hand_result:
        conn.close()
        return "Hand not found", 404
    
    # Check if user voted
    c.execute('SELECT vote_value FROM votes WHERE user_id = ? AND hand_id = ?', (user_id, hand_id))
    user_vote = c.fetchone()
    has_voted = user_vote is not None
    
    # Get all votes for this hand
    c.execute('SELECT vote_value, card_put_back FROM votes WHERE hand_id = ?', (hand_id,))
    all_votes = c.fetchall()
    
    conn.close()
    
    # Calculate vote statistics
    vote_stats = calculate_vote_stats(all_votes, hand_result[1], json.loads(hand_result[0]))
    
    cards = json.loads(hand_result[0])
    
    return render_template_string(DECK_TEMPLATE, 
                                   deck_name=deck_result[0],
                                   deck_id=deck_id,
                                   hand_id=hand_id,
                                   cards=json.dumps(cards),
                                   vote_stats=json.dumps(vote_stats),
                                   has_voted=has_voted,
                                   username=session['username'])

def calculate_vote_stats(votes, is_resolved, hand_cards):
    """Calculate statistics for a hand's votes including card put back percentages"""
    if not votes:
        return {
            'total': 0,
            'average': 0,
            'distribution': {0: 0, 1: 0, 2: 0, 2.5: 0, 3: 0, 4: 0, 5: 0},
            'resolved': False,
            'card_percentages': {}
        }
    
    vote_values = [v[0] for v in votes]
    distribution = {0: 0, 1: 0, 2: 0, 2.5: 0, 3: 0, 4: 0, 5: 0}
    for val in vote_values:
        if val in distribution:
            distribution[val] += 1
    average = statistics.mean(vote_values)
    
    # Calculate card put back percentages (only from keep votes: 3, 4, 5)
    card_put_back_counts = {}
    keep_votes = 0
    for vote_value, card_put_back in votes:
        if vote_value >= 3 and card_put_back:
            keep_votes += 1
            card_put_back_counts[card_put_back] = card_put_back_counts.get(card_put_back, 0) + 1
    
    card_percentages = {}
    if keep_votes > 0:
        for card in hand_cards:
            count = card_put_back_counts.get(card, 0)
            card_percentages[card] = (count / keep_votes) * 100
    
    return {
        'total': len(votes),
        'average': average,
        'distribution': distribution,
        'resolved': bool(is_resolved),
        'card_percentages': card_percentages
    }

@app.route('/api/vote', methods=['POST'])
@login_required
def vote():
    user_id = session['user_id']
    data = request.json
    hand_id = data['hand_id']
    vote_value = data['vote_value']
    card_put_back = data.get('card_put_back')  # Optional, only for keep votes
    
    # Validate vote value
    if vote_value not in [0, 1, 2, 2.5, 3, 4, 5]:
        return jsonify({'success': False, 'error': 'Invalid vote value'}), 400
    
    conn = sqlite3.connect('mulligan.db')
    c = conn.cursor()
    
    try:
        # Insert vote
        c.execute('INSERT INTO votes (user_id, hand_id, vote_value, card_put_back) VALUES (?, ?, ?, ?)',
                 (user_id, hand_id, vote_value, card_put_back))
        conn.commit()
        
        # Get hand cards
        c.execute('SELECT cards FROM hands WHERE id = ?', (hand_id,))
        hand_cards = json.loads(c.fetchone()[0])
        
        # Get all votes for this hand
        c.execute('SELECT vote_value, card_put_back FROM votes WHERE hand_id = ?', (hand_id,))
        all_votes = c.fetchall()
        
        # Check if hand should be marked as resolved
        is_resolved = check_if_resolved([v[0] for v in all_votes])
        
        # Update resolved status
        c.execute('UPDATE hands SET resolved = ? WHERE id = ?', (1 if is_resolved else 0, hand_id))
        conn.commit()
        
        c.execute('SELECT deck_id FROM hands WHERE id = ?', (hand_id,))
        deck_id = c.fetchone()[0]
        
        conn.close()
        
        vote_stats = calculate_vote_stats(all_votes, is_resolved, hand_cards)
        vote_stats['success'] = True
        vote_stats['deck_id'] = deck_id
        
        return jsonify(vote_stats)
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'success': False, 'error': 'Already voted on this hand'}), 400

def check_if_resolved(votes):
    """
    Check if a hand is resolved based on:
    - At least 5 votes
    - Standard deviation <= 1.3
    - Average <= 2.0 (mulligan consensus) OR >= 3.0 (keep consensus)
    """
    if len(votes) < 5:
        return False
    
    try:
        avg = statistics.mean(votes)
        std_dev = statistics.stdev(votes)
        
        # Check if consensus exists
        if std_dev <= 1.3 and (avg <= 2.0 or avg >= 3.0):
            return True
    except statistics.StatisticsError:
        # Not enough data variation
        return False
    
    return False

@app.route('/deck/<deck_id>/results')
@login_required
def deck_results(deck_id):
    user_id = session['user_id']
    page = request.args.get('page', 1, type=int)
    per_page = 20
    offset = (page - 1) * per_page
    
    conn = sqlite3.connect('mulligan.db')
    c = conn.cursor()
    
    # Get deck name
    c.execute('SELECT name FROM decks WHERE id = ?', (deck_id,))
    deck_result = c.fetchone()
    if not deck_result:
        conn.close()
        return "Deck not found", 404
    
    # Get total count of hands with votes
    c.execute('''SELECT COUNT(DISTINCT h.id) 
                 FROM hands h
                 JOIN votes v ON h.id = v.hand_id
                 WHERE h.deck_id = ?''', (deck_id,))
    total_hands = c.fetchone()[0]
    total_pages = max(1, (total_hands + per_page - 1) // per_page)
    
    # Get paginated hands with votes
    c.execute('''SELECT h.id, h.cards, h.resolved 
                 FROM hands h
                 WHERE h.deck_id = ? AND h.id IN (
                     SELECT DISTINCT hand_id FROM votes
                 )
                 ORDER BY (SELECT MAX(voted_at) FROM votes WHERE hand_id = h.id) DESC
                 LIMIT ? OFFSET ?''', (deck_id, per_page, offset))
    hands_raw = c.fetchall()
    
    # Vote label mapping
    vote_labels = {
        0: 'Snap Mulligan',
        1: 'Mulligan',
        2: 'Weak Mulligan',
        2.5: 'Play/Draw',
        3: 'Weak Keep',
        4: 'Keep',
        5: 'Snap Keep'
    }
    
    hands_data = []
    for hand_id, cards_json, resolved in hands_raw:
        # Get all votes for this hand
        c.execute('SELECT vote_value, card_put_back FROM votes WHERE hand_id = ?', (hand_id,))
        votes = c.fetchall()
        
        if not votes:
            continue
        
        # Check if current user voted on this hand
        c.execute('SELECT vote_value FROM votes WHERE hand_id = ? AND user_id = ?', (hand_id, user_id))
        user_vote_result = c.fetchone()
        user_vote = user_vote_result[0] if user_vote_result else None
        user_vote_label = vote_labels.get(user_vote, '') if user_vote else None
        
        hand_cards = json.loads(cards_json)
        vote_values = [v[0] for v in votes]
        
        # Calculate statistics
        distribution = {0: 0, 1: 0, 2: 0, 2.5: 0, 3: 0, 4: 0, 5: 0}
        for val in vote_values:
            if val in distribution:
                distribution[val] += 1
        average = statistics.mean(vote_values)
        std_dev = statistics.stdev(vote_values) if len(vote_values) > 1 else 0
        
        # Calculate card put back percentages
        card_put_back_counts = {}
        keep_votes = 0
        for vote_value, card_put_back in votes:
            if vote_value >= 3 and card_put_back:
                keep_votes += 1
                card_put_back_counts[card_put_back] = card_put_back_counts.get(card_put_back, 0) + 1
        
        card_percentages = {}
        if keep_votes > 0:
            for card in hand_cards:
                count = card_put_back_counts.get(card, 0)
                card_percentages[card] = (count / keep_votes) * 100
        
        hands_data.append({
            'id': hand_id,
            'cards': hand_cards,
            'total_votes': len(votes),
            'average': average,
            'std_dev': std_dev,
            'distribution': distribution,
            'resolved': bool(resolved),
            'keep_votes': keep_votes,
            'card_percentages': card_percentages,
            'user_vote': user_vote,
            'user_vote_label': user_vote_label
        })
    
    conn.close()
    
    return render_template_string(RESULTS_TEMPLATE,
                                   deck_name=deck_result[0],
                                   deck_id=deck_id,
                                   hands=hands_data,
                                   username=session['username'],
                                   page=page,
                                   total_pages=total_pages)

if __name__ == '__main__':
    import os
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=True, use_reloader=False)
