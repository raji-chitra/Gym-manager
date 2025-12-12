const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const mongoose = require("mongoose");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());
mongoose
  .connect(
    "mongodb+srv://rajalakshmim23it_db_user:fullstack@cluster0.mo6pmhv.mongodb.net/"
  )
  .then(() => console.log("MongoDB Connected"))
  .catch((err) => console.log("MongoDB Error:", err));

const UserSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
});

const User = mongoose.model("JwtUser", UserSchema);


const MemberSchema = new mongoose.Schema({
  name: { type: String, required: true },
  age: { type: Number, required: true },
  membershipType: { type: String, required: true },
  startDate: { type: Date, required: true },
  endDate: { type: Date, required: true },
  user: { type: mongoose.Schema.Types.ObjectId, ref: "JwtUser" },
});

const Member = mongoose.model("Member", MemberSchema);


const verifyToken = (req, res, next) => {
  let token = req.headers["authorization"];

  if (!token) return res.status(401).json({ message: "No token provided" });

  token = token.replace("Bearer ", "");

  jwt.verify(token, "jwt_secret", (err, decoded) => {
    if (err) return res.status(401).json({ message: "Invalid token" });

    req.userId = decoded.userId;
    next();
  });
};


app.post("/api/register", async (req, res) => {
  try {
    const { username, password } = req.body;

    const exists = await User.findOne({ username });
    if (exists) {
      return res.status(400).json({ message: "Username already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = new User({
      username,
      password: hashedPassword,
    });

    await newUser.save();

    res.status(201).json({ message: "Admin registered successfully" });
  } catch (err) {
    res.status(500).json({ message: "Registration failed" });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    const user = await User.findOne({ username });
    if (!user)
      return res.status(400).json({ message: "Invalid username or password" });

    const match = await bcrypt.compare(password, user.password);
    if (!match)
      return res.status(400).json({ message: "Invalid username or password" });

    const token = jwt.sign({ userId: user._id }, "jwt_secret", {
      expiresIn: "1h",
    });

    res.json({ token, userId: user._id });
  } catch (err) {
    res.status(500).json({ message: "Login failed" });
  }
});


app.post("/api/members", verifyToken, async (req, res) => {
  try {
    const { name, age, membershipType, startDate, endDate } = req.body;

    const exists = await Member.findOne({
      name,
      user: req.userId,
    });

    if (exists) {
      return res.status(400).json({ message: "Member already exists" });
    }

    const newMember = new Member({
      name,
      age,
      membershipType,
      startDate,
      endDate,
      user: req.userId,
    });

    await newMember.save();
    res.status(201).json({ message: "Member added successfully" });
  } catch (err) {
    res.status(500).json({ message: "Failed to add member" });
  }
});


app.get("/api/members", verifyToken, async (req, res) => {
  try {
    const members = await Member.find({ user: req.userId });
    res.json(members);
  } catch (err) {
    res.status(500).json({ message: "Error fetching members" });
  }
});

app.put("/api/members/:id", verifyToken, async (req, res) => {
  try {
    const { name, age, membershipType, startDate, endDate } = req.body;

    await Member.findOneAndUpdate(
      { _id: req.params.id, user: req.userId },
      { name, age, membershipType, startDate, endDate }
    );

    res.json({ message: "Member updated successfully" });
  } catch (err) {
    res.status(500).json({ message: "Error updating member" });
  }
});


app.delete("/api/members/:id", verifyToken, async (req, res) => {
  try {
    await Member.findOneAndDelete({
      _id: req.params.id,
      user: req.userId,
    });

    res.json({ message: "Member deleted successfully" });
  } catch (err) {
    res.status(500).json({ message: "Error deleting member" });
  }
});


app.listen(3000, () => console.log("Server running on port 3000"));
