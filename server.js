const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');

const app = express();
const port = 3000;

app.use(express.json());

// In-memory user data (replace with database)
const users = [];
const secretKey = 'your-secret-key'; // Replace with a strong secret

// Helper function to generate a JWT
const generateToken = (user) => {
  const payload = {
    userId: user.id,
    username: user.username,
  };
  return jwt.sign(payload, secretKey, { expiresIn: '1h' });
};

// Signup endpoint
app.post('/signup', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password are required' });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const newUser = {
    id: users.length + 1,
    username, 
    password: hashedPassword, // Store hashed password
  };

  users.push(newUser);

  res.status(201).json({ message: 'User created successfully' });
});

// Login endpoint
app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  const user = users.find((u) => u.username === username);

  if (!user) {
    return res.status(401).json({ message: 'Invalid credentials' });
  }

  const passwordMatch = await bcrypt.compare(password, user.password);

  if (!passwordMatch) {
    return res.status(401).json({ message: 'Invalid credentials' });
  }

  const token = generateToken(user);
  res.json({ token });
});

// Protected route example
app.get('/profile', (req, res) => {
    const authHeader = req.headers.authorization;
    if (!authHeader) {
        return res.status(401).json({message: 'No token provided'});
    }

    const token = authHeader.split(' ')[1];

    jwt.verify(token, secretKey, (err, decoded) => {
        if (err) {
            return res.status(403).json({message: 'Invalid token'});
        }

        res.json({ message: 'Profile accessed', user: decoded });
    });
});

app.listen(port, () => {
  console.log(`Server listening on port ${port}`);
});
