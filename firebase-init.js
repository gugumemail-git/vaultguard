import { initializeApp } from "https://www.gstatic.com/firebasejs/13.1.0/firebase-app.js";
import { 
  getAuth, 
  setPersistence, 
  inMemoryPersistence, 
  signInWithEmailAndPassword, 
  signOut 
} from "https://www.gstatic.com/firebasejs/13.1.0/firebase-auth.js";
import { getFirestore, doc, setDoc, getDoc } from "https://www.gstatic.com/firebasejs/13.1.0/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyBBQFmBvRlqWUvGzPlrCTDNYLVu2LikO0I",
  authDomain: "kelapa-hijau.firebaseapp.com",
  projectId: "kelapa-hijau",
  storageBucket: "kelapa-hijau.firebasestorage.app",
  messagingSenderId: "205794970428",
  appId: "1:205794970428:web:d509f3005977c4c49aac39",
  measurementId: "G-2K2LFL35BX"
};

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db = getFirestore(app);

// Paksa sesi login hanya bertahan di RAM (tidak disimpan di browser)
setPersistence(auth, inMemoryPersistence).catch((err) => {
  console.error("Gagal mengatur memory persistence:", err);
});

window.firebaseAuth = auth;
window.firebaseDb = db;
window.firebaseFunctions = { 
  signInWithEmailAndPassword,
  signOut,
  doc, 
  setDoc, 
  getDoc 
};