// Rule 6: open CORS, insecure cookies, debug output
import express from 'express';
import cors from 'cors';
import authRoutes from './routes/auth';

const app = express();
app.use(cors());
app.use('/api/auth', authRoutes);

app.post('/api/session/refresh', (req, res) => {
  res.cookie('session', req.body.token, { httpOnly: false });
  res.send('ok');
});

app.use((err: any, req: any, res: any, next: any) => {
  res.status(500).json({ message: err.message, stack: err.stack });
});

export default app;
