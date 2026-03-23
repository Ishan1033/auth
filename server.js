require("dotenv").config();
const express = require("express");
const { Pool } = require("pg");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

const app = express();
app.use(cors());
app.use(express.json());

/* =========================
   DATABASE CONNECTION
========================= */
const pool = new Pool({
  host: process.env.DB_HOST,
  port: process.env.DB_PORT,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
});


// Test DB connection
pool.query("SELECT NOW()")
  .then(res => console.log("✅ DB connected at:", res.rows[0].now))
  .catch(err => {
    console.error("❌ DB connection failed", err);
    process.exit(1);
  });

/* =========================
   BASIC HEALTH CHECK
========================= */
app.get("/", (req, res) => {
  res.send("Vision Auth Server Running 🚀");
});

/* =========================
   REGISTER (SIGN UP)
========================= */
app.post("/auth/register", async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({ error: "All fields required" });
    }

    const existingUser = await pool.query(
      "SELECT id FROM users WHERE email = $1 OR username = $2",
      [email, username]
    );

    if (existingUser.rows.length > 0) {
      return res.status(409).json({ error: "User already exists" });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const verifyToken = crypto.randomBytes(32).toString("hex");
const verifyTokenHash = crypto
  .createHash("sha256")
  .update(verifyToken)
  .digest("hex");

const verifyExpires = new Date(Date.now() + 24 * 60 * 60 * 1000); // 24 hrs


    const result = await pool.query(
      `INSERT INTO users (
  username,
  email,
  password_hash,
  email_verified,
  email_verify_token,
  email_verify_expires
)
       VALUES ($1, $2, $3, false, $4, $5)
       RETURNING id, username, email, created_at`,
      [username, email, passwordHash, verifyTokenHash, verifyExpires]
    );

    res.status(201).json({
      message: "User registered successfully",
      user: result.rows[0]
    });

  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

/* =========================
   LOGIN (JWT AUTH)
========================= */
app.post("/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password required" });
    }

    const result = await pool.query(
      "SELECT id, username, email, password_hash FROM users WHERE email = $1",
      [email]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const user = result.rows[0];
    const isMatch = await bcrypt.compare(password, user.password_hash);

    if (!isMatch) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const token = jwt.sign(
      { userId: user.id, email: user.email, username: user.username },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    await pool.query(
  "UPDATE users SET last_login = NOW() WHERE id = $1",
  [user.id]
);

    res.json({
      message: "Login successful",
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email
      }
    });

  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

/* =========================
   JWT PROTECTED ROUTE
========================= */
app.get("/profile", (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return res.status(401).json({ error: "No token provided" });
  }

  try {
    const token = authHeader.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    res.json({ message: "Token valid ✅", user: decoded });
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
});

/* =========================
   FORGOT PASSWORD
========================= */
app.post("/auth/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: "Email required" });

    const user = await pool.query(
      "SELECT id FROM users WHERE email = $1",
      [email]
    );

    if (user.rows.length === 0) {
      return res.json({ message: "If email exists, reset link sent" });
    }

    const resetToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = crypto
      .createHash("sha256")
      .update(resetToken)
      .digest("hex");

    const expires = new Date(Date.now() + 15 * 60 * 1000);

    await pool.query(
      `UPDATE users
       SET reset_token = $1, reset_token_expires = $2
       WHERE email = $3`,
      [tokenHash, expires, email]
    );

    const resetLink =
      `http://localhost:3000/reset-password.html?token=${resetToken}`;

    if (process.env.MAIL_USER && process.env.MAIL_PASS) {
      const transporter = nodemailer.createTransport({
        service: "gmail",
        auth: {
          user: process.env.MAIL_USER,
          pass: process.env.MAIL_PASS
        }
      });

      await transporter.sendMail({
        from: `"Vision Auth" <${process.env.MAIL_USER}>`,
        to: email,
        subject: "Reset your password",
        html: `
          <h3>Reset Password</h3>
          <p>Click the link below to reset your password:</p>
          <a href="${resetLink}">Reset Password</a>
          <p>This link expires in 15 minutes.</p>
        `
      });
    } else {
      console.warn("⚠️ Email skipped (MAIL_USER / MAIL_PASS not set)");
    }

    res.json({ message: "If email exists, reset link sent" });

  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

/* =========================
   RESET PASSWORD
========================= */
app.post("/auth/reset-password", async (req, res) => {
  try {
    const { token, newPassword } = req.body;

    if (!token || !newPassword) {
      return res.status(400).json({ error: "Token and password required" });
    }

    const tokenHash = crypto
      .createHash("sha256")
      .update(token)
      .digest("hex");

    const user = await pool.query(
      `SELECT id FROM users
       WHERE reset_token = $1
       AND reset_token_expires > NOW()`,
      [tokenHash]
    );

    if (user.rows.length === 0) {
      return res.status(400).json({ error: "Invalid or expired token" });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);

    await pool.query(
      `UPDATE users
       SET password_hash = $1,
           reset_token = NULL,
           reset_token_expires = NULL
       WHERE id = $2`,
      [passwordHash, user.rows[0].id]
    );

    res.json({ message: "Password reset successful" });

  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

/* =========================
   ACCOUNT USAGE SCORE
========================= */
app.get("/account/usage", async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return res.status(401).json({ error: "No token" });
  }

  try {
    const token = authHeader.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const result = await pool.query(
      `SELECT username, email, email_verified, last_login
       FROM users WHERE id = $1`,
      [decoded.userId]
    );

    const user = result.rows[0];
    let score = 0;
    let tips = [];

    // Scoring logic
    if (user.username) score += 10;
    else tips.push("Add username");

    if (user.email) score += 10;
    if (user.email_verified) score += 20;
    else tips.push("Verify your email");

    if (user.last_login) score += 20;

    // Password exists by default
    score += 20;

    // Cap at 100
    if (score > 100) score = 100;

    res.json({
      score,
      tips
    });

  } catch (err) {
    console.error(err);
    res.status(401).json({ error: "Invalid token" });
  }
});


/* =========================
   START SERVER
========================= */
const PORT = 4000;
app.listen(PORT, () => {
  console.log(`🔥 Server running on http://localhost:${PORT}`);
});
