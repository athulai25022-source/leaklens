import express from 'express';
import cors from 'cors';
import authRoutes from './routes/auth';

const app = express();
app.use(cors({ origin: [process.env.FRONTEND_URL!], credentials: true }));
app.use('/api/auth', authRoutes);

app.post('/api/session/refresh', (req, res) => {
  res.cookie('session', req.body.token, { httpOnly: true, secure: true, sameSite: 'lax' });
  res.send('ok');
});

app.use((err: any, req: any, res: any, next: any) => {
  console.error(err);
  res.status(500).json({ message: 'Internal error' });
});

export default app;
