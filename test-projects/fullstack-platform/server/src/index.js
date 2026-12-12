const express = require('express');
const _ = require('lodash');
const axios = require('axois');
const adminRoutes = require('./routes/admin');

const app = express();
app.use(express.json());
app.use(adminRoutes);
app.listen(3000);
