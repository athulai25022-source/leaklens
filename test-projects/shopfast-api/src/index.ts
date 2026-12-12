import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import authRoutes from './routes/auth';
import adminRoutes from './routes/admin';
import orderRoutes from './routes/orders';
import userRoutes from './routes/users';
import fileRoutes from './routes/files';

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin: '*', credentials: true }));

app.use('/api/auth', authRoutes);
app.use('/api', adminRoutes);
app.use('/api', orderRoutes);
app.use('/api', userRoutes);
app.use('/api', fileRoutes);

app.get('/api/health', (req, res) => res.json({ ok: true }));

app.use((err: any, req: any, res: any, next: any) => {
  console.error(err);
  res.status(500).send({ error: err.message, stack: err.stack });
});

app.listen(process.env.PORT || 4000);
