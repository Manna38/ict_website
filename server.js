
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();

// -------------------- BASIC SETTINGS --------------------

app.use(helmet());
app.use(express.json({ limit: "10kb" }));

const allowedOrigins = (process.env.CLIENT_URL || "")
  .split(",")
  .map(origin => origin.trim())
  .filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    callback(new Error("Not allowed by CORS"));
  }
}));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 200,
  standardHeaders: true,
  legacyHeaders: false
}));

// -------------------- DATABASE MODELS --------------------

const userSchema = new mongoose.Schema({
  name: {
    type: String,
    required: true,
    trim: true
  },
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true
  },
  password: {
    type: String,
    required: true,
    select: false
  },
  role: {
    type: String,
    enum: ["student", "admin"],
    default: "student"
  }
}, { timestamps: true });

const admissionSchema = new mongoose.Schema({
  student: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true
  },
  course: {
    type: String,
    required: true,
    trim: true
  },
  phone: {
    type: String,
    required: true,
    trim: true
  },
  address: {
    type: String,
    trim: true,
    default: ""
  },
  status: {
    type: String,
    enum: ["pending", "approved", "rejected"],
    default: "pending"
  }
}, { timestamps: true });

const messageSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  email: { type: String, required: true, trim: true },
  message: { type: String, required: true, trim: true }
}, { timestamps: true });

const paymentSchema = new mongoose.Schema({
  student: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true
  },
  amount: {
    type: Number,
    required: true,
    min: 1
  },
  method: {
    type: String,
    enum: ["bkash", "nagad", "bank", "other"],
    required: true
  },
  transactionReference: {
    type: String,
    required: true,
    trim: true
  },
  status: {
    type: String,
    enum: ["pending", "verified", "rejected"],
    default: "pending"
  }
}, { timestamps: true });

const User = mongoose.model("User", userSchema);
const Admission = mongoose.model("Admission", admissionSchema);
const Message = mongoose.model("Message", messageSchema);
const Payment = mongoose.model("Payment", paymentSchema);

// -------------------- AUTHENTICATION --------------------

function createToken(user) {
  return jwt.sign(
    {
      id: user._id.toString(),
      role: user.role
    },
    process.env.JWT_SECRET,
    { expiresIn: "1d" }
  );
}

async function auth(req, res, next) {
  try {
    const header = req.headers.authorization;

    if (!header || !header.startsWith("Bearer ")) {
      return res.status(401).json({
        message: "Please login first."
      });
    }

    const token = header.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const user = await User.findById(decoded.id);

    if (!user) {
      return res.status(401).json({
        message: "User not found."
      });
    }

    req.user = user;
    next();
  } catch (error) {
    return res.status(401).json({
      message: "Invalid or expired token."
    });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({
      message: "Admin access required."
    });
  }
  next();
}

// -------------------- HOME ROUTE --------------------

app.get("/", (req, res) => {
  res.send("MANNA ICT Private Care Backend is running!");
});

// -------------------- REGISTER --------------------

app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        message: "Name, email and password are required."
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        message: "Password must be at least 8 characters."
      });
    }

    const cleanEmail = email.trim().toLowerCase();

    const existingUser = await User.findOne({
      email: cleanEmail
    });

    if (existingUser) {
      return res.status(409).json({
        message: "Email already registered."
      });
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    const user = await User.create({
      name: name.trim(),
      email: cleanEmail,
      password: hashedPassword,
      role: "student"
    });

    const token = createToken(user);

    res.status(201).json({
      message: "Registration successful.",
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role
      }
    });
  } catch (error) {
    res.status(500).json({
      message: "Registration failed."
    });
  }
});

// -------------------- LOGIN --------------------

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        message: "Email and password are required."
      });
    }

    const user = await User.findOne({
      email: email.trim().toLowerCase()
    }).select("+password");

    if (!user) {
      return res.status(401).json({
        message: "Invalid email or password."
      });
    }

    const isMatch = await bcrypt.compare(
      password,
      user.password
    );

    if (!isMatch) {
      return res.status(401).json({
        message: "Invalid email or password."
      });
    }

    const token = createToken(user);

    res.json({
      message: "Login successful.",
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role
      }
    });
  } catch (error) {
    res.status(500).json({
      message: "Login failed."
    });
  }
});

// -------------------- CURRENT USER --------------------

app.get("/api/auth/me", auth, (req, res) => {
  res.json({
    user: {
      id: req.user._id,
      name: req.user.name,
      email: req.user.email,
      role: req.user.role
    }
  });
});

// -------------------- ADMISSION --------------------

app.post("/api/admissions", auth, async (req, res) => {
  try {
    const { course, phone, address } = req.body;

    if (!course || !phone) {
      return res.status(400).json({
        message: "Course and phone are required."
      });
    }

    const admission = await Admission.create({
      student: req.user._id,
      course,
      phone,
      address
    });

    res.status(201).json({
      message: "Admission application submitted.",
      admission
    });
  } catch (error) {
    res.status(500).json({
      message: "Admission submission failed."
    });
  }
});

// Student: view own admissions
app.get("/api/admissions/my", auth, async (req, res) => {
  try {
    const admissions = await Admission.find({
      student: req.user._id
    }).sort({ createdAt: -1 });

    res.json({ admissions });
  } catch (error) {
    res.status(500).json({
      message: "Could not load admissions."
    });
  }
});

// -------------------- CONTACT MESSAGE --------------------

app.post("/api/contact", async (req, res) => {
  try {
    const { name, email, message } = req.body;

    if (!name || !email || !message) {
      return res.status(400).json({
        message: "All fields are required."
      });
    }

    const newMessage = await Message.create({
      name,
      email,
      message
    });

    res.status(201).json({
      message: "Your message has been submitted.",
      id: newMessage._id
    });
  } catch (error) {
    res.status(500).json({
      message: "Message submission failed."
    });
  }
});

// -------------------- PAYMENT REQUEST --------------------

// This records a payment claim for admin review.
// It does NOT verify or collect money.
app.post("/api/payments/request", auth, async (req, res) => {
  try {
    const { amount, method, transactionReference } = req.body;

    if (
      !amount ||
      !Number.isFinite(Number(amount)) ||
      Number(amount) <= 0 ||
      !method ||
      !transactionReference
    ) {
      return res.status(400).json({
        message: "Valid amount, method and reference are required."
      });
    }

    const payment = await Payment.create({
      student: req.user._id,
      amount: Number(amount),
      method,
      transactionReference
    });

    res.status(201).json({
      message: "Payment request submitted for review.",
      payment
    });
  } catch (error) {
    res.status(500).json({
      message: "Payment request failed."
    });
  }
});

// Student: view own payment requests
app.get("/api/payments/my", auth, async (req, res) => {
  try {
    const payments = await Payment.find({
      student: req.user._id
    }).sort({ createdAt: -1 });

    res.json({ payments });
  } catch (error) {
    res.status(500).json({
      message: "Could not load payments."
    });
  }
});

// -------------------- ADMIN ROUTES --------------------

// View all admissions
app.get("/api/admin/admissions", auth, adminOnly, async (req, res) => {
  const admissions = await Admission.find()
    .populate("student", "name email")
    .sort({ createdAt: -1 });

  res.json({ admissions });
});

// Change admission status
app.patch(
  "/api/admin/admissions/:id",
  auth,
  adminOnly,
  async (req, res) => {
    const { status } = req.body;

    if (!["pending", "approved", "rejected"].includes(status)) {
      return res.status(400).json({
        message: "Invalid admission status."
      });
    }

    const admission = await Admission.findByIdAndUpdate(
      req.params.id,
      { status },
      { new: true, runValidators: true }
    );

    if (!admission) {
      return res.status(404).json({
        message: "Admission not found."
      });
    }

    res.json({
      message: "Admission status updated.",
      admission
    });
  }
);

// View all contact messages
app.get("/api/admin/messages", auth, adminOnly, async (req, res) => {
  const messages = await Message.find().sort({ createdAt: -1 });
  res.json({ messages });
});

// View all payment requests
app.get("/api/admin/payments", auth, adminOnly, async (req, res) => {
  const payments = await Payment.find()
    .populate("student", "name email")
    .sort({ createdAt: -1 });

  res.json({ payments });
});

// Verify or reject a payment claim
app.patch(
  "/api/admin/payments/:id",
  auth,
  adminOnly,
  async (req, res) => {
    const { status } = req.body;

    if (!["verified", "rejected"].includes(status)) {
      return res.status(400).json({
        message: "Status must be verified or rejected."
      });
    }

    const payment = await Payment.findByIdAndUpdate(
      req.params.id,
      { status },
      { new: true, runValidators: true }
    );

    if (!payment) {
      return res.status(404).json({
        message: "Payment not found."
      });
    }

    res.json({
      message: "Payment status updated.",
      payment
    });
  }
);

// -------------------- ADMIN ACCOUNT SETUP --------------------

async function createAdmin() {
  const email = process.env.ADMIN_EMAIL;
  const password = process.env.ADMIN_PASSWORD;
  const name = process.env.ADMIN_NAME || "Admin";

  if (!email || !password) {
    console.log("Admin setup skipped: ADMIN_EMAIL/PASSWORD missing.");
    return;
  }

  const existingAdmin = await User.findOne({
    email: email.toLowerCase()
  });

  if (!existingAdmin) {
    if (password.length < 12) {
      throw new Error("Admin password must be at least 12 characters.");
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    await User.create({
      name,
      email: email.toLowerCase(),
      password: hashedPassword,
      role: "admin"
    });

    console.log("Admin account created.");
  } else {
    console.log("Admin account already exists.");
  }
}

// -------------------- ERROR HANDLER --------------------

app.use((err, req, res, next) => {
  console.error(err.message);

  res.status(500).json({
    message: "Server error. Please try again."
  });
});

// -------------------- START SERVER --------------------

async function startServer() {
  try {
    if (!process.env.MONGODB_URI || !process.env.JWT_SECRET) {
      throw new Error("MONGODB_URI and JWT_SECRET are required in .env");
    }

    await mongoose.connect(process.env.MONGODB_URI);
    console.log("MongoDB connected successfully.");

    await createAdmin();

    const PORT = process.env.PORT || 5000;

    app.listen(PORT, () => {
      console.log(`Server running at http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error("Server startup failed:", error.message);
    process.exit(1);
  }
}

startServer();
