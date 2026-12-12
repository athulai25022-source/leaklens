import { createClient } from '@supabase/supabase-js';
import { collection, getDocs, getFirestore } from 'firebase/firestore';

const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);
const db = getFirestore();

export async function loadAdminUsers() {
  const res = await fetch('/api/admin/users');
  return res.json();
}

export async function loadInvoices() {
  return supabase.from('invoices').select('*');
}

export async function loadMessages() {
  return getDocs(collection(db, 'messages'));
}
