import os, re, sqlite3, requests, secrets, base64, time
from io import BytesIO
from functools import wraps
from datetime import datetime, timedelta
from PIL import Image, ImageOps, ImageDraw, ImageFont
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify, send_from_directory
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import timedelta

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRET_KEY = os.environ.get('SECRET_KEY')
if not SECRET_KEY:
    key_path = os.path.join(BASE_DIR, '.secret_key')
    if os.path.exists(key_path):
        with open(key_path) as f:
            SECRET_KEY = f.read().strip()
    else:
        SECRET_KEY = secrets.token_hex(32)
        with open(key_path, 'w') as f:
            f.write(SECRET_KEY)
app.secret_key = SECRET_KEY

app.config['UPLOAD_FOLDER'] = os.path.join(BASE_DIR, 'static/uploads')
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=1)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
DATABASE_URL = os.environ.get('DATABASE_URL', '')

USE_PG = 'postgres' in DATABASE_URL

def get_db():
    if USE_PG:
        import pg8000
        import ssl
        from urllib.parse import urlparse
        u = urlparse(DATABASE_URL)
        ctx = ssl.create_default_context()
        conn = pg8000.connect(
            user=u.username,
            password=u.password,
            host=u.hostname,
            port=u.port or 5432,
            database=u.path[1:],
            ssl_context=ctx
        )
        conn.autocommit = False
        return conn
    conn = sqlite3.connect(os.path.join(BASE_DIR, 'voting.db'))
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA foreign_keys=ON')
    return conn

def query(conn, sql, params=None):
    if params is None:
        params = []
    if USE_PG:
        sql = sql.replace('?', '%s')
    c = conn.cursor()
    c.execute(sql, params)
    return c

def fetchone(conn, sql, params=None):
    c = query(conn, sql, params)
    if USE_PG:
        cols = [d[0] for d in c.description] if c.description else []
        row = c.fetchone()
        if row:
            return dict(zip(cols, row))
        return None
    return c.fetchone()

def fetchall(conn, sql, params=None):
    c = query(conn, sql, params)
    if USE_PG:
        cols = [d[0] for d in c.description] if c.description else []
        return [dict(zip(cols, r)) for r in c.fetchall()]
    return c.fetchall()

def init_db():
    conn = get_db()
    ddl = [
        '''CREATE TABLE IF NOT EXISTS candidates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            name TEXT NOT NULL,
            image TEXT,
            image_data TEXT,
            image_type TEXT,
            house TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )''',
        '''CREATE TABLE IF NOT EXISTS votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            candidate_id INTEGER NOT NULL,
            voter_name TEXT NOT NULL,
            voter_class TEXT NOT NULL,
            voter_ip TEXT NOT NULL,
            is_vpn INTEGER DEFAULT 0,
            vpn_info TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )''',
        '''CREATE TABLE IF NOT EXISTS voter_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            voter_ip TEXT NOT NULL UNIQUE,
            voter_name TEXT NOT NULL,
            voter_class TEXT NOT NULL,
            voted_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )''',
        '''CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )'''
    ]
    for d in ddl:
        if USE_PG:
            d = d.replace('INTEGER PRIMARY KEY AUTOINCREMENT', 'SERIAL PRIMARY KEY').replace('DATETIME', 'TIMESTAMP')
        query(conn, d)
    for col in ('image_data TEXT', 'image_type TEXT'):
        try:
            query(conn, f"ALTER TABLE candidates ADD COLUMN {col}")
        except Exception:
            pass
    conn.commit()

    row = fetchone(conn, "SELECT key FROM settings WHERE key='admin_username'")
    if not row:
        query(conn, "INSERT INTO settings (key, value) VALUES ('admin_username', 'admin')")
        query(conn, "INSERT INTO settings (key, value) VALUES ('admin_password', ?)", (generate_password_hash('apc2026admin'),))
        conn.commit()
    conn.close()

init_db()

def get_admin_creds():
    conn = get_db()
    username = fetchone(conn, "SELECT value FROM settings WHERE key='admin_username'")
    password = fetchone(conn, "SELECT value FROM settings WHERE key='admin_password'")
    conn.close()
    return (username['value'] if username else 'admin',
            password['value'] if password else generate_password_hash('apc2026admin'))

def sanitise_input(text):
    if not text:
        return ''
    text = str(text).strip()
    text = re.sub(r'[<>\'";]', '', text)
    return text[:100]

RATE_LIMIT_STORE = {}
def rate_limit(ip, limit=3, window=60):
    now = time.time()
    if ip in RATE_LIMIT_STORE:
        RATE_LIMIT_STORE[ip] = [t for t in RATE_LIMIT_STORE[ip] if now - t < window]
        if len(RATE_LIMIT_STORE[ip]) >= limit:
            return True
        RATE_LIMIT_STORE[ip].append(now)
    else:
        RATE_LIMIT_STORE[ip] = [now]
    return False

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def process_image(file_storage):
    raw = file_storage.read()
    if not raw:
        return None, None
    try:
        img = Image.open(BytesIO(raw))
        img = ImageOps.exif_transpose(img)
        if img.mode in ('RGBA', 'LA', 'P'):
            rgba = img.convert('RGBA')
            bg = Image.new('RGB', rgba.size, (255, 255, 255))
            bg.paste(rgba, mask=rgba.split()[-1])
            img = bg
        else:
            img = img.convert('RGB')
        img.thumbnail((512, 512), Image.LANCZOS)
        buf = BytesIO()
        img.save(buf, format='JPEG', quality=82, optimize=True)
        return buf.getvalue(), 'image/jpeg'
    except Exception:
        return None, None

def cand_photo_url(candidate):
    if candidate is None:
        return None
    keys = candidate.keys() if hasattr(candidate, 'keys') else {}
    if 'image_data' in keys and candidate['image_data']:
        return url_for('candidate_image', candidate_id=candidate['id'])
    if 'image' in keys and candidate['image']:
        return url_for('uploaded_file', filename=candidate['image'])
    return None

app.jinja_env.globals['cand_photo_url'] = cand_photo_url

def _font(size, bold=False):
    roots = []
    sys_root = os.environ.get('SystemRoot') or 'C:/Windows'
    roots.append(sys_root)
    roots.append('C:/Windows')
    candidates = []
    for r in roots:
        if r:
            candidates.append(os.path.join(r, 'Fonts', 'arialbd.ttf' if bold else 'arial.ttf'))
    candidates += [
        '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
        '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',
        '/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf',
        '/usr/share/fonts/dejavu/DejaVuSans.ttf',
    ]
    for path in candidates:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
    try:
        return ImageFont.load_default(size=size)
    except Exception:
        return ImageFont.load_default()

def generate_result_image():
    try:
        conn = get_db()
        categories = [
            ('house_captain', 'House Captains'),
            ('head_boy', 'Head Boy'),
            ('deputy_head_boy', 'Deputy Head Boy'),
        ]
        sections = []
        for cat_key, cat_label in categories:
            rows = fetchall(conn, '''SELECT c.id, c.name, c.house, COUNT(v.id) as vote_count
                FROM candidates c
                LEFT JOIN votes v ON v.candidate_id = c.id AND v.category=? AND v.is_vpn=0
                WHERE c.category=?
                GROUP BY c.id, c.name, c.house
                ORDER BY vote_count DESC, c.name ASC''', (cat_key, cat_key))
            sections.append((cat_label, rows))
        total_votes = fetchone(conn, "SELECT COUNT(*) as cnt FROM votes WHERE is_vpn=0")['cnt']
        conn.close()
    except Exception as e:
        return None, str(e)

    W = 900
    M = 46
    header_h = 235
    section_title_h = 78
    row_h = 86
    section_gap = 36
    footer_h = 120
    content_w = W - M * 2

    rows_count = sum(len(r) for _, r in sections)
    height = header_h + footer_h
    for i, (_, r) in enumerate(sections):
        height += section_title_h + len(r) * row_h
        if i < len(sections) - 1:
            height += section_gap
    height = max(height, 900)

    img = Image.new('RGB', (W, height), (10, 10, 26))
    draw = ImageDraw.Draw(img)

    top_c = (10, 10, 26)
    bottom_c = (28, 12, 48)
    for y in range(height):
        t = y / max(height - 1, 1)
        col = tuple(int(top_c[i] + (bottom_c[i] - top_c[i]) * t) for i in range(3))
        draw.line([(0, y), (W, y)], fill=col)

    def truncate(text, max_chars):
        text = str(text or '').strip()
        if not text:
            return ''
        return text[:max_chars] + ('…' if len(text) > max_chars else '')

    title_font = _font(52, bold=True)
    badge_font = _font(21, bold=True)
    sub_font = _font(23)
    sec_font = _font(31, bold=True)
    name_font = _font(28, bold=False)
    votes_font = _font(34, bold=True)
    small_font = _font(20)
    tiny_font = _font(17)

    y = 0
    draw.ellipse([W - 150, -80, W + 60, 130], fill=(44, 20, 84))
    draw.ellipse([-90, height - 160, 120, height + 60], fill=(44, 20, 84))

    y = 54
    draw.rounded_rectangle([M, y, M + 34, y + 10], radius=5, fill=(139, 92, 246))
    draw.text((M + 46, y - 6), 'APC COLLEGE  •  JHELUM', font=badge_font, fill=(167, 139, 250))
    y += 40

    draw.text((M, y), 'Student Council 2026', font=title_font, fill=(255, 255, 255))
    y += 66

    draw.text((M, y), 'Election Results', font=_font(30, bold=True), fill=(167, 139, 250))
    draw.text((W - M, y), f'{total_votes} total votes', font=small_font, fill=(255, 255, 255), anchor='ra')
    y += 52

    draw.rounded_rectangle([M, y, W - M, y + 4], radius=2, fill=(139, 92, 246))
    y += 30

    cat_colors = {
        'House Captains': ((139, 92, 246), (124, 58, 237)),
        'Head Boy': ((0, 212, 255), (37, 99, 235)),
        'Deputy Head Boy': ((255, 77, 149), (219, 39, 119)),
    }

    def draw_section(label, rows):
        nonlocal y
        accent, bar_col = cat_colors.get(label, ((139, 92, 246), (124, 58, 237)))
        draw.rounded_rectangle([M, y + 6, M + 14, y + 6 + 14], radius=4, fill=accent)
        draw.text((M + 28, y), truncate(label, 26).upper(), font=sec_font, fill=(255, 255, 255))
        cat_total = sum(int(r['vote_count']) for r in rows)
        draw.text((W - M, y + 8), f'{cat_total} votes', font=tiny_font, fill=(255, 255, 255), anchor='ra')
        y += section_title_h

        if not rows:
            draw.text((M, y + 6), 'No candidates yet', font=small_font, fill=(255, 255, 255))
            y += row_h
            return

        max_votes = max(int(r['vote_count']) for r in rows) if rows else 0
        for i, r in enumerate(rows):
            name = truncate(r['name'], 38)
            count = int(r['vote_count'])
            is_winner = i == 0 and count > 0
            row_top = y

            if is_winner:
                draw.rounded_rectangle([M - 12, y + 12, M - 4, y + 54], radius=3, fill=(255, 200, 60))
                rank_mark = '★  '
            else:
                rank_mark = ''

            name_color = (255, 214, 102) if is_winner else (255, 255, 255)
            draw.text((M, y + 4), rank_mark + name, font=name_font, fill=name_color)

            draw.text((W - M, y + 4), str(count), font=votes_font, fill=accent if not is_winner else (255, 214, 102), anchor='ra')

            if is_winner:
                draw.text((W - M, y + 46), 'WINNER', font=tiny_font, fill=(255, 214, 102), anchor='ra')
            else:
                draw.text((W - M, y + 46), 'votes', font=tiny_font, fill=(255, 255, 255), anchor='ra')

            if r['house']:
                draw.text((M, y + 48), f'House: {truncate(r["house"], 30)}', font=tiny_font, fill=(255, 255, 255))

            if max_votes > 0:
                bar_w = int(content_w * count / max_votes)
                if count > 0 and bar_w < 8:
                    bar_w = 8
                draw.rounded_rectangle([M, y + 70, M + bar_w, y + 76], radius=3, fill=bar_col if not is_winner else (255, 200, 60))

            y += row_h
            draw.line([(M, y - 8), (W - M, y - 8)], fill=(255, 255, 255))

    for i, (label, rows) in enumerate(sections):
        draw_section(label, rows)
        if i < len(sections) - 1:
            y += section_gap

    y += 20
    draw.rounded_rectangle([M, y, W - M, y + 4], radius=2, fill=(139, 92, 246))
    y += 22
    draw.text((M, y), 'Results update in real time', font=small_font, fill=(139, 92, 246))
    draw.text((W - M, y), 'APC Student Council 2026', font=small_font, fill=(255, 255, 255), anchor='ra')
    y += 34
    draw.text((M, y), 'Generated: ' + datetime.now().strftime('%d %b %Y  %I:%M %p'), font=tiny_font, fill=(255, 255, 255))

    return img, None

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated

def get_client_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr

VPN_CACHE = {}
VPN_CACHE_TTL = 60 * 60 * 24
VPN_COOLDOWN_UNTIL = 0.0

def check_vpn(ip):
    global VPN_COOLDOWN_UNTIL
    now = time.time()
    cached = VPN_CACHE.get(ip)
    if cached and now - cached[0] < VPN_CACHE_TTL:
        return cached[1], cached[2]
    if now < VPN_COOLDOWN_UNTIL:
        return False, None
    try:
        resp = requests.get(
            f'http://ip-api.com/json/{ip}?fields=status,proxy,hosting,query,isp,org,country,regionName,city',
            timeout=3
        )
        data = resp.json()
        if data.get('status') == 'success':
            is_vpn = bool(data.get('proxy', False) or data.get('hosting', False))
            VPN_CACHE[ip] = (now, is_vpn, data)
            return is_vpn, data
        if resp.status_code == 429 or data.get('status') == 'fail':
            VPN_COOLDOWN_UNTIL = now + 10
        return False, None
    except Exception:
        VPN_COOLDOWN_UNTIL = now + 5
        return False, None

def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate'
    return response

@app.after_request
def apply_headers(response):
    return add_security_headers(response)

@app.route('/')
def index():
    conn = get_db()
    house_captains = fetchall(conn, "SELECT * FROM candidates WHERE category='house_captain' ORDER BY name")
    head_boys = fetchall(conn, "SELECT * FROM candidates WHERE category='head_boy' ORDER BY name")
    deputy_head_boys = fetchall(conn, "SELECT * FROM candidates WHERE category='deputy_head_boy' ORDER BY name")
    conn.close()
    houses_order = ['Unity', 'Faith', 'Discipline', 'Tolerance']
    house_groups = {h: [c for c in house_captains if c['house'] == h] for h in houses_order}
    uncategorised = [c for c in house_captains if c['house'] not in houses_order]
    return render_template('index.html', house_captains=house_captains, house_groups=house_groups,
                         houses_order=houses_order, uncategorised=uncategorised,
                         head_boys=head_boys, deputy_head_boys=deputy_head_boys)

@app.route('/vote', methods=['POST'])
def vote():
    client_ip = get_client_ip()
    if rate_limit(client_ip, 5, 30):
        return jsonify({'success': False, 'error': 'Too many attempts. Please wait.'}), 429
    voter_name = sanitise_input(request.form.get('voter_name', ''))
    voter_class = sanitise_input(request.form.get('voter_class', ''))
    house_vote = request.form.get('house_vote', '')
    head_vote = request.form.get('head_vote', '')
    deputy_vote = request.form.get('deputy_vote', '')
    if not voter_name or not voter_class:
        return jsonify({'success': False, 'error': 'Name and Class are required'}), 400
    if not house_vote or not head_vote or not deputy_vote:
        return jsonify({'success': False, 'error': 'You must vote in all 3 categories'}), 400
    for vid in [house_vote, head_vote, deputy_vote]:
        if not vid.isdigit():
            return jsonify({'success': False, 'error': 'Invalid vote data'}), 400
    conn = get_db()
    existing = fetchone(conn, "SELECT id FROM voter_ips WHERE voter_ip=?", (client_ip,))
    if existing:
        conn.close()
        return jsonify({'success': False, 'error': 'This IP has already voted. Only one vote per IP is allowed.'}), 403
    is_vpn, vpn_data = check_vpn(client_ip)
    vpn_info_str = ''
    if vpn_data:
        vpn_info_str = f"ISP: {vpn_data.get('isp','')}, Org: {vpn_data.get('org','')}, Location: {vpn_data.get('country','')}, {vpn_data.get('regionName','')}, {vpn_data.get('city','')}"
    try:
        query(conn, "INSERT INTO votes (category, candidate_id, voter_name, voter_class, voter_ip, is_vpn, vpn_info) VALUES (?,?,?,?,?,?,?)",
              ('house_captain', house_vote, voter_name, voter_class, client_ip, 1 if is_vpn else 0, vpn_info_str))
        query(conn, "INSERT INTO votes (category, candidate_id, voter_name, voter_class, voter_ip, is_vpn, vpn_info) VALUES (?,?,?,?,?,?,?)",
              ('head_boy', head_vote, voter_name, voter_class, client_ip, 1 if is_vpn else 0, vpn_info_str))
        query(conn, "INSERT INTO votes (category, candidate_id, voter_name, voter_class, voter_ip, is_vpn, vpn_info) VALUES (?,?,?,?,?,?,?)",
              ('deputy_head_boy', deputy_vote, voter_name, voter_class, client_ip, 1 if is_vpn else 0, vpn_info_str))
        query(conn, "INSERT INTO voter_ips (voter_ip, voter_name, voter_class) VALUES (?,?,?)",
              (client_ip, voter_name, voter_class))
        conn.commit()
        conn.close()
        return jsonify({'success': True, 'vpn_flagged': is_vpn})
    except Exception as e:
        conn.close()
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    admin_user, admin_pass = get_admin_creds()
    if request.method == 'POST':
        client_ip = get_client_ip()
        if rate_limit(client_ip, 5, 120):
            flash('Too many login attempts. Try again later.', 'error')
            return render_template('admin_login.html')
        username = sanitise_input(request.form.get('username', ''))
        password = request.form.get('password', '')
        if not username or not password:
            flash('Username and password are required', 'error')
            return render_template('admin_login.html')
        if username == admin_user and check_password_hash(admin_pass, password):
            session['admin_logged_in'] = True
            session.permanent = True
            return redirect(url_for('admin_dashboard'))
        flash('Invalid credentials', 'error')
    return render_template('admin_login.html')

@app.route('/admin/change_credentials', methods=['POST'])
@login_required
def change_credentials():
    current_username = sanitise_input(request.form.get('current_username', ''))
    current_password = request.form.get('current_password', '')
    new_username = sanitise_input(request.form.get('new_username', ''))
    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')
    if len(new_username) < 3:
        flash('Username must be at least 3 characters', 'error')
        return redirect(url_for('admin_dashboard'))
    if len(new_password) < 6:
        flash('Password must be at least 6 characters', 'error')
        return redirect(url_for('admin_dashboard'))
    admin_user, admin_pass = get_admin_creds()
    if current_username != admin_user or not check_password_hash(admin_pass, current_password):
        flash('Current credentials are incorrect', 'error')
        return redirect(url_for('admin_dashboard'))
    if not new_username or not new_password:
        flash('New username and password are required', 'error')
        return redirect(url_for('admin_dashboard'))
    if new_password != confirm_password:
        flash('New passwords do not match', 'error')
        return redirect(url_for('admin_dashboard'))
    conn = get_db()
    query(conn, "UPDATE settings SET value=? WHERE key='admin_username'", (new_username,))
    query(conn, "UPDATE settings SET value=? WHERE key='admin_password'", (generate_password_hash(new_password),))
    conn.commit()
    conn.close()
    flash('Credentials updated successfully. Please login again.', 'success')
    session.pop('admin_logged_in', None)
    return redirect(url_for('admin_login'))

@app.route('/admin/logout')
def admin_logout():
    session.pop('admin_logged_in', None)
    return redirect(url_for('admin_login'))

@app.route('/admin')
@login_required
def admin_dashboard():
    conn = get_db()
    house_captains = fetchall(conn, "SELECT * FROM candidates WHERE category='house_captain' ORDER BY name")
    head_boys = fetchall(conn, "SELECT * FROM candidates WHERE category='head_boy' ORDER BY name")
    deputy_head_boys = fetchall(conn, "SELECT * FROM candidates WHERE category='deputy_head_boy' ORDER BY name")
    total_votes = fetchone(conn, "SELECT COUNT(*) as cnt FROM votes")['cnt']
    unique_voters = fetchone(conn, "SELECT COUNT(*) as cnt FROM voter_ips")['cnt']
    vpn_votes = fetchone(conn, "SELECT COUNT(*) as cnt FROM votes WHERE is_vpn=1")['cnt']
    conn.close()
    return render_template('admin_dashboard.html', house_captains=house_captains,
                         head_boys=head_boys, deputy_head_boys=deputy_head_boys,
                         total_votes=total_votes, unique_voters=unique_voters, vpn_votes=vpn_votes)

@app.route('/admin/add_candidate', methods=['POST'])
@login_required
def add_candidate():
    name = sanitise_input(request.form.get('name', ''))
    category = request.form.get('category', '')
    house = sanitise_input(request.form.get('house', ''))
    file = request.files.get('image')
    valid_categories = {'house_captain', 'head_boy', 'deputy_head_boy'}
    if not name or category not in valid_categories:
        flash('Valid name and category are required', 'error')
        return redirect(url_for('admin_dashboard'))
    if category == 'house_captain' and house not in ('Unity', 'Faith', 'Discipline', 'Tolerance', ''):
        flash('Invalid house selection', 'error')
        return redirect(url_for('admin_dashboard'))
    filename = None
    image_data = None
    image_type = None
    if file and file.filename:
        if allowed_file(file.filename):
            filename = secure_filename(f"{category}_{name}_{file.filename}")
            processed, mime = process_image(file)
            file.stream.seek(0)
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            if processed:
                image_data = base64.b64encode(processed).decode('ascii')
                image_type = mime
        else:
            flash('Invalid file type. Allowed: png, jpg, jpeg, gif, webp', 'error')
            return redirect(url_for('admin_dashboard'))
    conn = get_db()
    if category == 'house_captain':
        query(conn, "INSERT INTO candidates (category, name, image, image_data, image_type, house) VALUES (?,?,?,?,?,?)",
              (category, name, filename, image_data, image_type, house))
    else:
        query(conn, "INSERT INTO candidates (category, name, image, image_data, image_type) VALUES (?,?,?,?,?)",
              (category, name, filename, image_data, image_type))
    conn.commit()
    conn.close()
    flash('Candidate added successfully', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/delete_candidate/<int:candidate_id>')
@login_required
def delete_candidate(candidate_id):
    conn = get_db()
    candidate = fetchone(conn, "SELECT * FROM candidates WHERE id=?", (candidate_id,))
    if candidate and candidate['image']:
        img_path = os.path.join(app.config['UPLOAD_FOLDER'], candidate['image'])
        if os.path.exists(img_path):
            os.remove(img_path)
    query(conn, "DELETE FROM candidates WHERE id=?", (candidate_id,))
    conn.commit()
    conn.close()
    flash('Candidate deleted', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/delete_votes', methods=['POST'])
@login_required
def delete_votes():
    vote_ids = request.form.getlist('vote_ids')
    if vote_ids:
        conn = get_db()
        placeholders = ','.join('?' * len(vote_ids))
        query(conn, f'DELETE FROM votes WHERE id IN ({placeholders})', vote_ids)
        conn.commit()
        conn.close()
        flash(f'Deleted {len(vote_ids)} vote(s)', 'success')
    return redirect(url_for('admin_results'))

@app.route('/admin/results')
@login_required
def admin_results():
    conn = get_db()
    categories = ['house_captain', 'head_boy', 'deputy_head_boy']
    results = {}
    for cat in categories:
        rows = fetchall(conn, '''SELECT v.candidate_id, c.name, c.image, c.house, COUNT(*) as vote_count
            FROM votes v JOIN candidates c ON v.candidate_id = c.id
            WHERE v.category=? AND v.is_vpn=0
            GROUP BY v.candidate_id, c.name, c.image, c.house ORDER BY vote_count DESC''', (cat,))
        results[cat] = rows
    all_votes = fetchall(conn, '''SELECT v.*, c.name as candidate_name, c.house as candidate_house
        FROM votes v JOIN candidates c ON v.candidate_id = c.id
        ORDER BY v.created_at DESC''')
    conn.close()
    return render_template('admin_results.html', results=results, all_votes=all_votes)

@app.route('/admin/share-result-image')
@login_required
def share_result_image():
    img, err = generate_result_image()
    if err or img is None:
        return 'Failed to generate result image', 500
    buf = BytesIO()
    img.save(buf, format='PNG')
    resp = app.response_class(buf.getvalue(), mimetype='image/png')
    resp.headers['Content-Disposition'] = 'inline'
    return resp

@app.route('/admin/share-result')
@login_required
def share_result_page():
    return render_template('share_result.html')

@app.route('/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

@app.route('/candidate-image/<int:candidate_id>')
def candidate_image(candidate_id):
    conn = get_db()
    row = fetchone(conn, "SELECT image_data, image_type FROM candidates WHERE id=?", (candidate_id,))
    conn.close()
    if not row or not row['image_data']:
        return ('', 404)
    data = base64.b64decode(row['image_data'])
    resp = app.response_class(data, mimetype=row['image_type'] or 'image/jpeg')
    resp.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
    return resp

@app.route('/keep-alive')
def keep_alive():
    return 'ok', 200

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=False, host='0.0.0.0', port=port)
