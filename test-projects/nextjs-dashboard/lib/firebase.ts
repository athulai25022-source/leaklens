import { initializeApp } from 'firebase/app';

// Firebase web keys are public identifiers, but still flagged as "check this"
export const app = initializeApp({
  apiKey: 'AIzaSyFAKE_firebaseWebKey-0123456789abc',
  authDomain: 'dashboard-demo.firebaseapp.com',
  projectId: 'dashboard-demo',
});
