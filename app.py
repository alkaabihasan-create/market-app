import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse

# Flask & Extensions
from flask import (Flask, render_template, request, redirect, url_for, flash,
                   jsonify, session, abort)
from flask_sqlalchemy import SQLAlchemy
from flask_mail import Mail, Message
from sqlalchemy import func, cast, Integer
from flask_login import (UserMixin, login_user, LoginManager, login_required,
                         logout_user, current_user)
from flask_bcrypt import Bcrypt
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

app = Flask(__name__)

# --- CONFIGURATION ---
# Every secret comes from the environment. Never commit real credentials.
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-only-insecure-key')

# Email (password reset). Set MAIL_USERNAME / MAIL_PASSWORD on the host.
app.config['MAIL_SERVER'] = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.environ.get('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = os.environ.get('MAIL_USE_TLS', 'true').lower() == 'true'
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('MAIL_DEFAULT_SENDER') or app.config['MAIL_USERNAME']
app.config['MAIL_SUPPRESS_SEND'] = os.environ.get('MAIL_SUPPRESS_SEND', 'false').lower() == 'true'

# The single admin account, identified by email.
app.config['ADMIN_EMAIL'] = os.environ.get('ADMIN_EMAIL', 'alkaabihasan@gmail.com')

# Uploads: files live in <UPLOAD_FOLDER>; the DB stores 'static/uploads/<name>'.
app.config['UPLOAD_FOLDER'] = os.environ.get(
    'UPLOAD_FOLDER', os.path.join(app.root_path, 'static', 'uploads'))
app.config['MAX_CONTENT_LENGTH'] = int(os.environ.get('MAX_UPLOAD_MB', 32)) * 1024 * 1024
ALLOWED_IMAGE_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
UPLOAD_URL_PREFIX = 'static/uploads/'

# CSRF protection for every POST form (can be switched off for debugging only).
app.config['CSRF_ENABLED'] = os.environ.get('CSRF_ENABLED', 'true').lower() == 'true'

# --- SMART DATABASE CONNECTION ---
database_url = os.environ.get('DATABASE_URL')
if database_url and database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql://", 1)

app.config['SQLALCHEMY_DATABASE_URI'] = database_url or 'sqlite:///elanat.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Initialize Extensions
mail = Mail(app)
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# --- HELPER FUNCTIONS ---
USERNAME_RE = re.compile(r'^[a-zA-Z0-9_.]+$')
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')


def is_strong_password(password):
    if len(password) < 8: return False
    if not re.search(r"[A-Z]", password): return False
    if not re.search(r"[a-z]", password): return False
    if not re.search(r"[0-9]", password): return False
    return True


def normalize_phone(phone):
    """Strip spaces, dashes, brackets and a leading '+' / '00'.

    Returns the digits-only number (what wa.me links need), or None if the
    result is not a plausible international number (7-15 digits).
    """
    digits = re.sub(r'[\s\-()+]', '', phone or '')
    if digits.startswith('00'):
        digits = digits[2:]
    if not digits.isdigit() or not 7 <= len(digits) <= 15:
        return None
    return digits


def allowed_image(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_IMAGE_EXTENSIONS


def parse_price(raw):
    """Return the price as a non-negative int, or None if invalid."""
    try:
        price = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return price if price >= 0 else None


def is_safe_redirect(target):
    """Only allow redirects back to this site (prevents open redirects)."""
    if not target:
        return False
    host = urlparse(request.host_url)
    dest = urlparse(urljoin(request.host_url, target))
    return dest.scheme in ('http', 'https') and dest.netloc == host.netloc


def redirect_back(default_endpoint='home'):
    for target in (request.form.get('next'), request.referrer):
        if is_safe_redirect(target):
            return redirect(target)
    return redirect(url_for(default_endpoint))


def delete_upload(db_path):
    """Remove an uploaded file from disk given its stored 'static/uploads/..' path."""
    if not db_path or not db_path.startswith(UPLOAD_URL_PREFIX):
        return
    name = os.path.basename(db_path)
    full_path = os.path.join(app.config['UPLOAD_FOLDER'], name)
    try:
        os.remove(full_path)
    except OSError:
        pass


# --- CSRF PROTECTION ---
def generate_csrf_token():
    if '_csrf_token' not in session:
        session['_csrf_token'] = secrets.token_hex(32)
    return session['_csrf_token']


app.jinja_env.globals['csrf_token'] = generate_csrf_token


@app.before_request
def csrf_protect():
    if request.method != 'POST' or not app.config['CSRF_ENABLED']:
        return
    sent = request.form.get('csrf_token') or request.headers.get('X-CSRFToken')
    expected = session.get('_csrf_token')
    if not sent or not expected or not secrets.compare_digest(sent, expected):
        abort(400, description='Invalid or missing CSRF token. Reload the page and try again.')


@app.errorhandler(RequestEntityTooLarge)
def too_large(e):
    flash(f"Upload too large (max {app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)} MB).", 'error')
    return redirect(url_for('sell'))


# --- DATABASE MODELS ---

# ASSOCIATION TABLE FOR FAVORITES
user_favorites = db.Table('user_favorites',
    db.Column('user_id', db.Integer, db.ForeignKey('user.id'), primary_key=True),
    db.Column('item_id', db.Integer, db.ForeignKey('item.id'), primary_key=True)
)


class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(20), nullable=False, unique=True)
    email = db.Column(db.String(120), nullable=False, unique=True)
    phone = db.Column(db.String(20), nullable=False)
    password = db.Column(db.String(80), nullable=False)
    reset_token = db.Column(db.String(100), nullable=True)
    token_expiry = db.Column(db.DateTime, nullable=True)

    # RELATIONSHIP: This loads the user's favorite items as a list
    favorites = db.relationship('Item', secondary=user_favorites, backref='favorited_by', lazy=True)


class Item(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    price = db.Column(db.Integer, nullable=False)
    category = db.Column(db.String(50), nullable=False)
    condition = db.Column(db.String(50), nullable=False)
    tags = db.Column(db.String(200), nullable=True)
    description = db.Column(db.Text, nullable=False)

    # MAIN IMAGE (Kept for Home Page/Dashboard compatibility)
    image = db.Column(db.String(100), nullable=False)

    date_posted = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))  # naive UTC

    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    owner = db.relationship('User', backref=db.backref('items', lazy=True))

    # RELATIONSHIP TO IMAGE TABLE: item.gallery gives all images
    gallery = db.relationship('ItemImage', backref='item', lazy=True, cascade="all, delete-orphan")


# STORES MULTIPLE IMAGES PER ITEM
class ItemImage(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    image_file = db.Column(db.String(100), nullable=False)
    item_id = db.Column(db.Integer, db.ForeignKey('item.id'), nullable=False)


@login_manager.unauthorized_handler
def unauthorized():
    """Send guests to login, then back to where they were.

    For POST actions (e.g. the wishlist heart) the page to return to is the
    one the form was on, because the action URL itself only accepts POST.
    """
    flash('Please log in to access this page.', 'info')
    if request.method == 'GET':
        target = request.full_path.rstrip('?')
    else:
        target = request.referrer if is_safe_redirect(request.referrer) else None
    return redirect(url_for('login', next=target) if target else url_for('login'))


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# --- FAVORITES ROUTES ---

@app.route('/favorite/<int:item_id>', methods=['POST'])
@login_required
def toggle_favorite(item_id):
    item = db.get_or_404(Item, item_id)

    if item in current_user.favorites:
        current_user.favorites.remove(item)
        flash('Removed from wishlist.', 'info')
    else:
        current_user.favorites.append(item)
        flash('Added to wishlist!', 'success')

    db.session.commit()
    return redirect_back('home')


@app.route('/wishlist')
@login_required
def wishlist():
    items = current_user.favorites
    return render_template('wishlist.html', items=items)


# --- LISTINGS ---

@app.route('/')
def home():
    query = request.args.get('q')
    if query:
        search_term = f"%{query}%"
        items = Item.query.filter(
            (Item.name.ilike(search_term)) |
            (Item.description.ilike(search_term))
        ).all()
    else:
        items = Item.query.all()
    return render_template('home.html', items=items)


@app.route('/item/<int:id>')
def item_detail(id):
    item = db.get_or_404(Item, id)
    return render_template('detail.html', item=item)


@app.route('/sell', methods=['GET', 'POST'])
@login_required
def sell():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        price = parse_price(request.form.get('price'))
        category = request.form.get('category', '').strip()
        description = request.form.get('description', '').strip()
        condition = request.form.get('condition', '').strip()
        tags = request.form.get('tags', '').strip()

        if not all([name, category, description, condition]):
            flash('Please fill in all required fields.', 'error')
            return render_template('sell.html'), 400
        if len(name) > 100 or len(category) > 50 or len(condition) > 50 or len(tags) > 200:
            flash('One of the fields is too long.', 'error')
            return render_template('sell.html'), 400
        if price is None:
            flash('Price must be a whole number of 0 or more.', 'error')
            return render_template('sell.html'), 400

        images = [img for img in request.files.getlist('images') if img and img.filename]
        if not images:
            flash('Please add at least one photo.', 'error')
            return render_template('sell.html'), 400
        bad = [img.filename for img in images if not allowed_image(img.filename)]
        if bad:
            flash('Only image files are allowed (png, jpg, jpeg, gif, webp).', 'error')
            return render_template('sell.html'), 400

        # Save files under short unique names (the DB column holds 100 chars).
        saved_paths = []
        for img in images:
            ext = secure_filename(img.filename).rsplit('.', 1)[-1].lower()
            unique_filename = f"{uuid.uuid4().hex}.{ext}"
            img.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_filename))
            saved_paths.append(UPLOAD_URL_PREFIX + unique_filename)

        new_item = Item(
            name=name, price=price, category=category,
            condition=condition, tags=tags, description=description,
            image=saved_paths[0],  # Main thumbnail = first photo
            owner=current_user
        )
        for path in saved_paths:
            new_item.gallery.append(ItemImage(image_file=path))
        db.session.add(new_item)
        db.session.commit()

        flash('Item listed successfully!', 'success')
        return redirect(url_for('dashboard'))

    return render_template('sell.html')


# --- AUTH ROUTES ---

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        phone = normalize_phone(request.form.get('phone', ''))
        password = request.form.get('password', '')

        if not USERNAME_RE.match(username):
            flash('Username format invalid.', 'error')
            return render_template('register.html')
        if len(username) < 3 or len(username) > 20:
            flash('Username length invalid.', 'error')
            return render_template('register.html')
        if not EMAIL_RE.match(email) or len(email) > 120:
            flash('Please enter a valid email address.', 'error')
            return render_template('register.html')
        if phone is None:
            flash('Please enter a valid mobile number with country code (e.g. 971501234567).', 'error')
            return render_template('register.html')
        if not is_strong_password(password):
            flash('Password must be 8+ characters with upper-case, lower-case and a number.', 'error')
            return render_template('register.html')
        if User.query.filter_by(username=username).first():
            flash('Username taken.', 'error')
            return render_template('register.html')
        if User.query.filter(func.lower(User.email) == email).first():
            flash('Email registered.', 'error')
            return redirect(url_for('login'))

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        new_user = User(username=username, email=email, phone=phone, password=hashed_password)
        db.session.add(new_user)
        db.session.commit()
        flash('Account created! Login.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        user = User.query.filter(func.lower(User.email) == email).first()
        if user and bcrypt.check_password_hash(user.password, password):
            login_user(user)
            next_page = request.args.get('next')
            if is_safe_redirect(next_page):
                return redirect(next_page)
            return redirect(url_for('home'))
        else:
            flash('Login Failed.', 'error')
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('home'))


# --- FORGOT PASSWORD ---
@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        user = User.query.filter(func.lower(User.email) == email).first()

        if user:
            token = secrets.token_hex(16)
            user.reset_token = token
            user.token_expiry = datetime.now() + timedelta(hours=1)
            db.session.commit()

            reset_link = url_for('reset_password', token=token, _external=True)

            try:
                msg = Message('Password Reset Request', recipients=[user.email])
                msg.body = f'''To reset your password, visit the following link:
{reset_link}

If you did not make this request, simply ignore this email.
'''
                mail.send(msg)
                flash('Email sent! Please check your inbox.', 'success')

            except Exception as e:
                app.logger.error("Error sending email: %s", e)
                flash('There was an issue sending the email. Try again later.', 'error')

            return redirect(url_for('login'))
        else:
            flash('Email not found.', 'error')

    return render_template('forgot_password.html')


@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    user = User.query.filter_by(reset_token=token).first()
    if not user or not user.token_expiry or user.token_expiry < datetime.now():
        flash('Invalid/Expired token.', 'error')
        return redirect(url_for('forgot_password'))
    if request.method == 'POST':
        new_password = request.form.get('password', '')
        if not is_strong_password(new_password):
            flash('Password weak.', 'error')
            return redirect(request.url)
        user.password = bcrypt.generate_password_hash(new_password).decode('utf-8')
        user.reset_token = None
        user.token_expiry = None
        db.session.commit()
        flash('Password reset.', 'success')
        return redirect(url_for('login'))
    return render_template('reset_password.html')


# --- DELETE & DASHBOARD ---
@app.route('/delete/<int:id>', methods=['POST'])
@login_required
def delete_item(id):
    item = db.get_or_404(Item, id)
    if item.owner_id != current_user.id:
        flash("Permission denied.", "error")
        return redirect(url_for('dashboard'))
    paths = {item.image} | {img.image_file for img in item.gallery}
    db.session.delete(item)
    db.session.commit()
    for path in paths:
        delete_upload(path)
    flash("Item deleted.", "success")
    return redirect(url_for('dashboard'))


@app.route('/dashboard')
@login_required
def dashboard():
    user_items = Item.query.filter_by(owner_id=current_user.id).all()
    return render_template('dashboard.html', items=user_items)


# --- ADMIN ---
@app.route('/admin')
@login_required
def admin():
    if current_user.email.lower() != app.config['ADMIN_EMAIL'].lower():
        flash("Access denied.", "error")
        return redirect(url_for('home'))
    total_users = User.query.count()
    total_items = Item.query.count()
    total_value = db.session.query(func.sum(cast(Item.price, Integer))).scalar() or 0
    return render_template('admin.html', users=total_users, items=total_items, value=total_value)


# --- API ---
@app.route('/api/search')
def search_api():
    query = request.args.get('q', '')
    db_query = Item.query
    if query:
        search_term = f"%{query}%"
        db_query = db_query.filter(
            (Item.name.ilike(search_term)) |
            (Item.description.ilike(search_term)) |
            (Item.tags.ilike(search_term))
        )
    items = db_query.all()
    results = []
    for item in items:
        results.append({
            'id': item.id,
            'name': item.name,
            'price': item.price,
            'image': item.image,
            'category': item.category,
            'condition': item.condition
        })
    return jsonify(results)


# --- CREATE DB ---
with app.app_context():
    db.create_all()

if __name__ == '__main__':
    app.run(debug=os.environ.get('FLASK_DEBUG') == '1')
