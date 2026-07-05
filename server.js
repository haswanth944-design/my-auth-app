require("dotenv").config();
 
// --- DNS FIX ---
// Windows/router DNS resolvers often fail to resolve the SRV record that
// "mongodb+srv://" URIs need (error: querySrv ETIMEOUT). Forcing Node to use
// public DNS servers (Google + Cloudflare) for this lookup fixes it without
// needing to change any OS-level network settings.
const dns = require("dns");
dns.setServers(["8.8.8.8", "1.1.1.1"]);
 
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
 
const app = express();
 
app.use(express.json());
app.use(express.static("public"));
 
if (!process.env.MONGO_URI) {
  console.error("❌ MONGO_URI is missing. Check that your .env file exists and is named exactly '.env'.");
  process.exit(1);
}
 
// Connect to MongoDB
mongoose
  .connect(process.env.MONGO_URI, {
    serverSelectionTimeoutMS: 10000,
  })
  .then(() => {
    console.log("✅ MongoDB Connected");
  })
  .catch((err) => {
    console.error("❌ MongoDB Error:", err.message);
    console.error(
      "If this is a 'querySrv ETIMEOUT' error, try the non-SRV connection string fallback (see README)."
    );
  });
 
// User Schema
const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
  },
  email: {
    type: String,
    required: true,
    unique: true,
  },
  password: {
    type: String,
    required: true,
  },
});
 
// Hash Password
userSchema.pre("save", async function (next) {
  if (!this.isModified("password")) return next();
 
  const salt = await bcrypt.genSalt(10);
  this.password = await bcrypt.hash(this.password, salt);
  next();
});
 
const User = mongoose.model("User", userSchema);
 
// Register
app.post("/api/register", async (req, res) => {
  try {
    const { username, email, password } = req.body;
 
    const exists = await User.findOne({ email });
 
    if (exists) {
      return res.status(400).json({
        message: "Email already exists",
      });
    }
 
    const user = new User({
      username,
      email,
      password,
    });
 
    await user.save();
 
    res.status(201).json({
      message: "Registration Successful",
    });
  } catch (err) {
    console.log(err);
    res.status(500).json({
      message: "Server Error",
    });
  }
});
 
// Login
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;
 
    const user = await User.findOne({ email });
 
    if (!user) {
      return res.status(400).json({
        message: "Invalid Email",
      });
    }
 
    const match = await bcrypt.compare(password, user.password);
 
    if (!match) {
      return res.status(400).json({
        message: "Invalid Password",
      });
    }
 
    res.json({
      message: "Login Successful",
    });
  } catch (err) {
    console.log(err);
    res.status(500).json({
      message: "Server Error",
    });
  }
});
 
// Get Users
app.get("/api/users", async (req, res) => {
  const users = await User.find({}, "-password");
  res.json(users);
});
 
const PORT = process.env.PORT || 3000;
 
app.listen(PORT, () => {
  console.log(`🚀 Server Running at http://localhost:${PORT}`);
});
 

