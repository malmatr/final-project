const fs = require("fs");
const path = require("path");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const usersFile = path.join(__dirname, "../data/users.json");

// helper to read users
const getUsers = () => {
  const data = fs.readFileSync(usersFile);
  return JSON.parse(data);
};

// helper to save users
const saveUsers = (users) => {
  fs.writeFileSync(usersFile, JSON.stringify(users, null, 2));
};

// SIGNUP
exports.signup = async (req, res) => {
  const { email, password } = req.body;

  let users = getUsers();

  const userExists = users.find((u) => u.email === email);
  if (userExists) {
    return res.status(400).json({ message: "User already exists" });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const newUser = {
    id: Date.now(),
    email,
    password: hashedPassword,
  };

  users.push(newUser);
  saveUsers(users);

  res.json({ message: "User created successfully" });
};

// LOGIN
exports.login = async (req, res) => {
  const { email, password } = req.body;

  let users = getUsers();

  const user = users.find((u) => u.email === email);
  if (!user) {
    return res.status(400).json({ message: "Invalid credentials" });
  }

  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) {
    return res.status(400).json({ message: "Invalid credentials" });
  }

  const token = jwt.sign({ id: user.id }, "secretkey", { expiresIn: "1h" });

  res.json({ token });
};
