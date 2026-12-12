import { createClient } from '@supabase/supabase-js';

export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);

export async function searchDocs(term: string) {
  return supabase.from('documents').select('*').or(`title.ilike.%${term}%,body.ilike.%${term}%`);
}
