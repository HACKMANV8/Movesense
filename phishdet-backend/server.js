


require('dotenv').config();




const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const morgan = require('morgan');
const fs = require('fs');
const path = require('path');

// after other requires
const { connect: connectDB } = require('./utils/db');
const incidentsRoutes = require('./routes/incidents');


const scanRoutes = require('./routes/scan');
const emailRoutes = require('./routes/email');
const textRoutes = require('./routes/text');

const PORT = process.env.PORT || 5000;
const app = express();

// attempt connection but do NOT block server start for long
connectDB().catch(err => {
  console.error('MongoDB connection error (startup):', err.message);
});

// Security + parsing
app.use(helmet());
app.use(cors({ origin: true }));
app.use(express.json({ limit: '500kb' }));

app.use('/api/scan/email', emailRoutes);
app.use('/api/incidents', incidentsRoutes);
app.use('/api/scan/text', textRoutes);

// Logging to file + console
const logDir = path.join(__dirname, 'logs');
if (!fs.existsSync(logDir)) fs.mkdirSync(logDir);
const accessLogStream = fs.createWriteStream(path.join(logDir, 'access.log'), { flags: 'a' });

app.use(morgan('combined', { stream: accessLogStream }));
app.use(morgan('dev'));



// Basic rate limiter
const limiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 60, // limit each IP to 60 requests per windowMs
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(limiter);

// Routes
app.use('/api/scan', scanRoutes);

// Health
app.get('/api/health', (req, res) => res.json({ status: 'ok', uptime: process.uptime() }));

// Error handler
app.use((err, req, res, next) => {
  console.error(err);
  return res.status(500).json({ error: 'Internal server error' });
});

// Start
const http = require('http');
const server = http.createServer(app);
const { initSocket } = require('./realtime/socket');

server.listen(PORT, () => {
  console.log(`PhishDet API running on port ${PORT}`);
});

// init socket after server created
initSocket(server);
