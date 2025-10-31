import express from "express";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();
const app = express();
app.use(express.json());

// ==========================
// 1️⃣ Sample Users Database
// ==========================
const users = [
  { id: 1, username: "admin", password: "admin123", role: "Admin" },
  { id: 2, username: "mod", password: "mod123", role: "Moderator" },
  { id: 3, username: "user", password: "user123", role: "User" }
];

// ==========================
// 2️⃣ Login Route - issues JWT
// ==========================
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  const user = users.find(
    (u) => u.username === username && u.password === password
  );

  if (!user) {
    return res.status(401).json({ error: "Invalid username or password" });
  }

  // Include role inside JWT payload
  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({
    message: "Login successful",
    token,
    role: user.role
  });
});

// ==========================
// 3️⃣ Middleware: Verify Token
// ==========================
function verifyToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(403).json({ error: "Access denied. Token missing." });
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) return res.status(401).json({ error: "Invalid or expired token." });
    req.user = decoded;
    next();
  });
}

// ==========================
// 4️⃣ Middleware: Check Role
// ==========================
function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: "Unauthorized" });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ error: `Access denied for role: ${req.user.role}` });
    }

    next();
  };
}

// ==========================
// 5️⃣ Protected Routes
// ==========================

// General User Profile (Accessible to all logged-in users)
app.get("/profile", verifyToken, (req, res) => {
  res.json({
    message: `Welcome, ${req.user.username}!`,
    role: req.user.role
  });
});

// Moderator Route
app.get(
  "/moderator/manage",
  verifyToken,
  authorizeRoles("Moderator", "Admin"),
  (req, res) => {
    res.json({
      message: "Moderator Management Panel Access Granted ✅",
      user: req.user
    });
  }
);

// Admin Dashboard Route
app.get("/admin/dashboard", verifyToken, authorizeRoles("Admin"), (req, res) => {
  res.json({
    message: "Admin Dashboard Access Granted ✅",
    user: req.user
  });
});

// Public route
app.get("/", (req, res) => {
  res.send("Public route — no token required!");
});

// ==========================
// 6️⃣ Start Server
// ==========================
const PORT = process.env.PORT || 5000;
app.listen(PORT, () =>
  console.log(`✅ Server running at http://localhost:${PORT}`)
);
