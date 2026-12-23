const express = require('express');
const app = express();
const PORT = process.env.PORT || 3000;

// Allows your server to read JSON data sent from forms/frontend
app.use(express.json());

// Serves your existing index.html and public folder
app.use(express.static(__dirname));

// A simple test API route
app.get('/api/hello', (req, res) => {
  res.json({ status: 'success', message: 'Hello from Node.js!' });
});

// Start the server (0.0.0.0 is required for Render)
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server is running at http://localhost:${PORT}`);
});
