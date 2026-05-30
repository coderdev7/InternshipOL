const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const { body, validationResult } = require('express-validator');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// --- 1. Database Setup (Mitigating SQL Injection) ---
// Using SQLite. In production, use PostgreSQL or MySQL.
const db = new sqlite3.Database(':memory:'); 

db.serialize(() => {
    // We store the 2FA secret to validate codes later
    db.run(`CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        two_fa_secret TEXT,
        is_2fa_enabled BOOLEAN DEFAULT 0
    )`);
});

// --- 2. Secure Session Management ---
app.use(session({
    secret: 'YOUR_SUPER_SECRET_KEY_NEVER_HARDCODE_THIS', // Use environment variables in production
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true, // Prevents client-side JS from reading the cookie (Mitigates XSS)
        secure: process.env.NODE_ENV === 'production', // Requires HTTPS in production
        maxAge: 1000 * 60 * 60 * 24 // 1 day
    }
}));

// Middleware to protect routes
const requireAuth = (req, res, next) => {
    if (!req.session.userId) return res.status(401).json({ error: "Unauthorized" });
    next();
};

// --- 3. User Registration (Password Hashing & Validation) ---
app.post('/register', 
    // Input Validation
    body('username').isAlphanumeric().isLength({ min: 3, max: 30 }).trim().escape(),
    body('password').isLength({ min: 8 }),
    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

        const { username, password } = req.body;

        try {
            // Hash the password with a salt factor of 12
            const saltRounds = 12;
            const hashedPassword = await bcrypt.hash(password, saltRounds);

            // Parameterized Query: The '?' prevents SQL Injection
            const stmt = db.prepare("INSERT INTO users (username, password) VALUES (?, ?)");
            stmt.run([username, hashedPassword], function(err) {
                if (err) return res.status(400).json({ error: "Username already exists" });
                res.status(201).json({ message: "User registered successfully", userId: this.lastID });
            });
            stmt.finalize();
        } catch (error) {
            res.status(500).json({ error: "Server error" });
        }
});

// --- 4. User Login & Session Creation ---
app.post('/login', async (req, res) => {
    const { username, password } = req.body;

    // Parameterized query to safely fetch the user
    db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
        if (err || !user) return res.status(401).json({ error: "Invalid credentials" });

        // Compare the submitted password against the stored bcrypt hash
        const match = await bcrypt.compare(password, user.password);
        if (!match) return res.status(401).json({ error: "Invalid credentials" });

        // If 2FA is enabled, require a token verification step
        if (user.is_2fa_enabled) {
            req.session.tempUserId = user.id; // Store temporarily until 2FA is verified
            return res.status(206).json({ message: "2FA token required", requires2FA: true });
        }

        // Establish the secure session
        req.session.userId = user.id;
        res.json({ message: "Login successful" });
    });
});

// --- 5. Two-Factor Authentication (Optional/Bonus) ---

// Generate a 2FA Secret and QR Code for an authenticated user
app.post('/2fa/setup', requireAuth, (req, res) => {
    const secret = speakeasy.generateSecret({ name: "MySecureApp" });
    
    db.run("UPDATE users SET two_fa_secret = ? WHERE id = ?", [secret.base32, req.session.userId], (err) => {
        if (err) return res.status(500).json({ error: "Database error" });
        
        QRCode.toDataURL(secret.otpauth_url, (err, data_url) => {
            res.json({ secret: secret.base32, qrCode: data_url });
        });
    });
});

// Verify 2FA Token and enable it, OR complete login
app.post('/2fa/verify', (req, res) => {
    const { token } = req.body;
    const userId = req.session.userId || req.session.tempUserId;

    if (!userId) return res.status(401).json({ error: "Unauthorized" });

    db.get("SELECT two_fa_secret FROM users WHERE id = ?", [userId], (err, user) => {
        if (err || !user || !user.two_fa_secret) return res.status(400).json({ error: "2FA setup required" });

        const verified = speakeasy.totp.verify({
            secret: user.two_fa_secret,
            encoding: 'base32',
            token: token
        });

        if (verified) {
            // Enable 2FA in DB if this was the setup phase
            if (req.session.userId) {
                db.run("UPDATE users SET is_2fa_enabled = 1 WHERE id = ?", [userId]);
                return res.json({ message: "2FA successfully enabled" });
            }
            
            // Or finalize the login if this was an authentication attempt
            if (req.session.tempUserId) {
                req.session.userId = req.session.tempUserId;
                delete req.session.tempUserId;
                return res.json({ message: "Login complete" });
            }
        } else {
            res.status(400).json({ error: "Invalid 2FA token" });
        }
    });
});

// --- 6. Logout Management ---
app.post('/logout', requireAuth, (req, res) => {
    req.session.destroy(err => {
        if (err) return res.status(500).json({ error: "Could not log out" });
        res.clearCookie('connect.sid'); // Clears the session cookie
        res.json({ message: "Logged out successfully" });
    });
});

app.listen(3000, () => console.log('Secure server running on port 3000'));
