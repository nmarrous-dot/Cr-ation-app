from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime, timedelta
from collections import defaultdict
import os, time, threading, requests

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'thermo-secret-bakher-2024')
ADMIN_USERNAME = 'nouhailathermo' 

basedir = os.path.abspath(os.path.dirname(__file__))

# Railway utilise /tmp pour les fichiers temporaires
if os.environ.get('RAILWAY_ENVIRONMENT'):
    db_path = '/tmp'
else:
    db_path = basedir

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(db_path, 'default.db')
app.config['SQLALCHEMY_BINDS'] = {
    'users':    'sqlite:///' + os.path.join(db_path, 'users.db'),
    'calculs':  'sqlite:///' + os.path.join(db_path, 'calculs.db'),
    'security': 'sqlite:///' + os.path.join(db_path, 'security.db'),
}
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ══════════════════════════════════════════════════════════════════════════════
# MODÈLES
# ══════════════════════════════════════════════════════════════════════════════

class User(db.Model):
    __bind_key__ = 'users'
    __tablename__ = 'users'
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(80),  unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)

    def set_password(self, p):   self.password_hash = generate_password_hash(p)
    def check_password(self, p): return check_password_hash(self.password_hash, p)

class Calcul(db.Model):
    __bind_key__ = 'calculs'
    __tablename__ = 'calculs'
    id       = db.Column(db.Integer, primary_key=True)
    user_id  = db.Column(db.Integer, nullable=False)
    username = db.Column(db.String(80), nullable=False)
    x1       = db.Column(db.Float)
    x2       = db.Column(db.Float)
    p_bulle  = db.Column(db.Float)
    y1       = db.Column(db.Float)
    y2       = db.Column(db.Float)

class IPLog(db.Model):
    __bind_key__ = 'security'
    __tablename__ = 'ip_logs'
    id         = db.Column(db.Integer, primary_key=True)
    ip         = db.Column(db.String(64), nullable=False)
    route      = db.Column(db.String(200))
    method     = db.Column(db.String(10))
    status     = db.Column(db.String(20), default='ok')   # ok / blocked / ddos
    country    = db.Column(db.String(100), default='Unknown')
    city       = db.Column(db.String(100), default='Unknown')
    lat        = db.Column(db.Float, default=0.0)
    lon        = db.Column(db.Float, default=0.0)
    timestamp  = db.Column(db.DateTime, default=datetime.utcnow)

class BlockedIP(db.Model):
    __bind_key__ = 'security'
    __tablename__ = 'blocked_ips'
    id         = db.Column(db.Integer, primary_key=True)
    ip         = db.Column(db.String(64), unique=True, nullable=False)
    reason     = db.Column(db.String(200))
    blocked_at = db.Column(db.DateTime, default=datetime.utcnow)

with app.app_context():
    db.create_all()
    print("✅ users.db + calculs.db + security.db créés")

# ══════════════════════════════════════════════════════════════════════════════
# RATE LIMITING + ANTI-DDOS (en mémoire)
# ══════════════════════════════════════════════════════════════════════════════

request_counts  = defaultdict(list)   # ip -> [timestamps]
RATE_LIMIT      = 60     # requêtes max
RATE_WINDOW     = 60     # par 60 secondes
DDOS_THRESHOLD  = 200    # bloc automatique si > 200 req/min
lock            = threading.Lock()

geo_cache = {}   # cache ip -> geo info

def get_real_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers['X-Forwarded-For'].split(',')[0].strip()
    return request.remote_addr or '0.0.0.0'

def get_geo(ip):
    if ip in geo_cache:
        return geo_cache[ip]
    # IPs locales
    if ip.startswith('127.') or ip.startswith('192.168.') or ip == '0.0.0.0':
        info = {'country':'Local','city':'Localhost','lat':0.0,'lon':0.0}
        geo_cache[ip] = info
        return info
    try:
        r = requests.get(f'http://ip-api.com/json/{ip}?fields=country,city,lat,lon,status',
                         timeout=3)
        d = r.json()
        if d.get('status') == 'success':
            info = {'country': d.get('country','Unknown'),
                    'city':    d.get('city','Unknown'),
                    'lat':     d.get('lat', 0.0),
                    'lon':     d.get('lon', 0.0)}
        else:
            info = {'country':'Unknown','city':'Unknown','lat':0.0,'lon':0.0}
    except:
        info = {'country':'Unknown','city':'Unknown','lat':0.0,'lon':0.0}
    geo_cache[ip] = info
    return info

def log_request(ip, status='ok'):
    geo = get_geo(ip)
    try:
        log = IPLog(
            ip=ip, route=request.path, method=request.method,
            status=status,
            country=geo['country'], city=geo['city'],
            lat=geo['lat'], lon=geo['lon']
        )
        db.session.add(log)
        db.session.commit()
    except:
        db.session.rollback()

def is_blocked(ip):
    return BlockedIP.query.filter_by(ip=ip).first() is not None

def block_ip(ip, reason='DDoS automatique'):
    try:
        if not BlockedIP.query.filter_by(ip=ip).first():
            db.session.add(BlockedIP(ip=ip, reason=reason))
            db.session.commit()
    except:
        db.session.rollback()

def check_rate_limit(ip):
    now = time.time()
    with lock:
        # Nettoyage fenêtre glissante
        request_counts[ip] = [t for t in request_counts[ip] if now - t < RATE_WINDOW]
        request_counts[ip].append(now)
        count = len(request_counts[ip])

    if count > DDOS_THRESHOLD:
        block_ip(ip, f'DDoS automatique: {count} req/min')
        log_request(ip, 'ddos')
        return 'ddos'
    if count > RATE_LIMIT:
        log_request(ip, 'blocked')
        return 'limited'
    return 'ok'

@app.before_request
def firewall():
    # Ignorer les assets statiques
    if request.path.startswith('/static'):
        return None

    ip = get_real_ip()

    # IP bloquée ?
    if is_blocked(ip):
        log_request(ip, 'blocked')
        abort(403)

    # Rate limit
    status = check_rate_limit(ip)
    if status == 'ddos':
        abort(429)
    if status == 'limited':
        return jsonify({'error': 'Trop de requêtes. Réessayez dans 60s.'}), 429

    # Log normal (async pour ne pas bloquer)
    threading.Thread(target=log_request, args=(ip, 'ok'), daemon=True).start()

# ══════════════════════════════════════════════════════════════════════════════
# DÉCORATEURS
# ══════════════════════════════════════════════════════════════════════════════

def login_required(f):
    def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('nouhailathermo') != ADMIN_USERNAME:
            abort(403)
        return f(*args, **kwargs)
    return decorated
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Veuillez vous connecter.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

# ══════════════════════════════════════════════════════════════════════════════
# ROUTES AUTH
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form['username'].strip()
        email    = request.form['email'].strip().lower()
        password = request.form['password']
        confirm  = request.form['confirm_password']

        if password != confirm:
            flash('Les mots de passe ne correspondent pas.', 'danger')
            return render_template('register.html')
        if len(password) < 6:
            flash('Mot de passe trop court (min 6).', 'danger')
            return render_template('register.html')
        if User.query.filter_by(username=username).first():
            flash("Nom d'utilisateur déjà pris.", 'danger')
            return render_template('register.html')
        if User.query.filter_by(email=email).first():
            flash('Email déjà utilisé.', 'danger')
            return render_template('register.html')

        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash('Compte créé ! Connectez-vous.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            session['user_id']  = user.id
            session['username'] = user.username
            flash(f'Bienvenue, {user.username} !', 'success')
            return redirect(url_for('index'))
        flash('Identifiants incorrects.', 'danger')
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Vous êtes déconnecté.', 'info')
    return redirect(url_for('login'))

# ══════════════════════════════════════════════════════════════════════════════
# ROUTE PRINCIPALE — CALCULS
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/', methods=['GET', 'POST'])
@login_required
def index():
    res = None
    if request.method == 'POST':
        x1 = float(request.form['x1'])
        x2 = float(request.form['x2'])
        p1_sat, p2_sat = 101.3, 40.0
        p_bulle = (x1 * p1_sat) + (x2 * p2_sat)
        y1 = (x1 * p1_sat) / p_bulle
        y2 = 1 - y1
        db.session.add(Calcul(
            user_id=session['user_id'], username=session['username'],
            x1=x1, x2=x2, p_bulle=p_bulle, y1=y1, y2=y2
        ))
        db.session.commit()
        res = {'p_bulle': p_bulle, 'y1': y1, 'y2': y2, 'x1': x1, 'x2': x2}

    historique = Calcul.query.filter_by(
        user_id=session['user_id']
    ).order_by(Calcul.id.desc()).limit(20).all()

    return render_template('index.html', result=res, historique=historique,
                           username=session['username'])

# ══════════════════════════════════════════════════════════════════════════════
# ADMIN — HEATMAP + SÉCURITÉ
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/admin')
@login_required
@admin_required 
def admin():
    total_req   = IPLog.query.count()
    blocked_req = IPLog.query.filter_by(status='blocked').count()
    ddos_req    = IPLog.query.filter_by(status='ddos').count()
    blocked_ips = BlockedIP.query.order_by(BlockedIP.blocked_at.desc()).all()
    recent_logs = IPLog.query.order_by(IPLog.timestamp.desc()).limit(50).all()

    # Données heatmap
    heatmap_data = db.session.query(
        IPLog.lat, IPLog.lon, IPLog.country, IPLog.city,
        db.func.count(IPLog.id).label('count')
    ).filter(
        IPLog.lat != 0, IPLog.lon != 0
    ).group_by(IPLog.lat, IPLog.lon).all()

    # Top pays
    top_countries = db.session.query(
        IPLog.country, db.func.count(IPLog.id).label('count')
    ).group_by(IPLog.country).order_by(db.text('count DESC')).limit(10).all()

    return render_template('admin.html',
        total_req=total_req, blocked_req=blocked_req, ddos_req=ddos_req,
        blocked_ips=blocked_ips, recent_logs=recent_logs,
        heatmap_data=heatmap_data, top_countries=top_countries,
        username=session['username']
    )

@app.route('/admin/unblock/<ip>')
@login_required
@admin_required 
def unblock_ip(ip):
    b = BlockedIP.query.filter_by(ip=ip).first()
    if b:
        db.session.delete(b)
        db.session.commit()
        flash(f'IP {ip} débloquée.', 'success')
    return redirect(url_for('admin'))

@app.route('/admin/block/<ip>')
@login_required
@admin_required 
def manual_block(ip):
    block_ip(ip, 'Blocage manuel admin')
    flash(f'IP {ip} bloquée.', 'warning')
    return redirect(url_for('admin'))

@app.route('/api/heatmap')
@login_required
@admin_required 
def api_heatmap():
    data = db.session.query(
        IPLog.lat, IPLog.lon,
        db.func.count(IPLog.id).label('count')
    ).filter(IPLog.lat != 0, IPLog.lon != 0).group_by(IPLog.lat, IPLog.lon).all()
    return jsonify([{'lat': r.lat, 'lon': r.lon, 'count': r.count} for r in data])

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
    @app.errorhandler(403)
def forbidden(e):
    return render_template('403.html'), 403